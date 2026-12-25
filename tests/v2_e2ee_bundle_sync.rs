#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;

use arlog::adapters::outbound::crypto::{
    Ed25519EventSigner, Ed25519SignatureVerifier, FileKeystore, KEYSTORE_ENV_VAR,
    SYNC_BUNDLE_MAGIC, open_and_verify_sync_bundle, parse_sync_bundle_envelope, seal_sync_bundle,
};
use arlog::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use arlog::core::domain::{
    AuthorityTier, BranchMeta, DEFAULT_BRANCH, Event, EventDetail, GENESIS_HASH, LocalBranchState,
    LocalWorkspaceSnapshot, MAX_BRANCH_NAME_BYTES, MAX_SYNC_BUNDLE_BYTES, MAX_SYNC_SESSIONS,
    MachineRecord, MachineRegistry, SCHEMA_VERSION_V1, SessionState, SyncBranchSnapshot,
    SyncBundlePayload, SyncHeadPointer, SyncSessionSnapshot, validate_branch_name,
};
use arlog::core::ports::{EventSigner, Hasher, LedgerStore};
use arlog::core::services::{derive_autofork_branch_name, plan_sync_import};
use arlog::error::ArlogError;
use serde_json::Value;
use tempfile::TempDir;
use zeroize::Zeroizing;

fn arlog_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_arlog"))
}

fn run_arlog(ws: &Path, ks: &Path, args: &[&str]) -> std::process::Output {
    arlog_bin()
        .current_dir(ws)
        .env(KEYSTORE_ENV_VAR, ks)
        .env_remove("ARLOG_PASSPHRASE")
        .args(args)
        .output()
        .expect("spawn arlog binary")
}

fn assert_ok(out: &std::process::Output, label: &str) -> String {
    assert!(
        out.status.success(),
        "{label} failed (code {:?}):\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn machine_pubkey(ws: &Path, ks: &Path, machine_id: &str) -> String {
    let stdout = assert_ok(
        &run_arlog(ws, ks, &["machine", "list", "--json"]),
        "machine list",
    );
    let doc: Value = serde_json::from_str(&stdout).expect("machine list JSON");
    doc["machines"][machine_id]["public_key"]
        .as_str()
        .expect("public_key string")
        .to_owned()
}

fn export_recovery(ws: &Path, ks: &Path) -> String {
    assert_ok(
        &run_arlog(ws, ks, &["key", "export-recovery"]),
        "export recovery",
    )
    .trim()
    .to_owned()
}

fn setup_two_synced_machines() -> (TempDir, PathBuf, PathBuf, PathBuf, PathBuf) {
    let root = TempDir::new().expect("tempdir");
    let ws_a = root.path().join("ws_a");
    let ws_b = root.path().join("ws_b");
    let ks_a = root.path().join("ks_a");
    let ks_b = root.path().join("ks_b");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();

    // Machine A initializes and enrolls as `desktop`.
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "machine init A",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Shared goal 1"]),
        "goal 1",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Shared goal 2"]),
        "goal 2",
    );

    // Export recovery token and initial bundle from A.
    let token = export_recovery(&ws_a, &ks_a);
    let bundle_init = root.path().join("init.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", bundle_init.to_str().unwrap()],
        ),
        "export init bundle",
    );

    // Machine B initializes fresh workspace, imports recovery token, bootstraps from bundle,
    // and enrolls itself as `laptop`.
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["key", "import-recovery", "--token", &token]),
        "import recovery B",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["sync", "import", "--in", bundle_init.to_str().unwrap()],
        ),
        "bootstrap import B",
    );
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["machine", "init", "--id", "laptop"]),
        "machine init B",
    );

    // Machine A explicitly trusts `laptop`.
    let pub_b = machine_pubkey(&ws_b, &ks_b, "laptop");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["machine", "trust", "--id", "laptop", "--pubkey", &pub_b],
        ),
        "A trusts laptop",
    );

    (root, ws_a, ks_a, ws_b, ks_b)
}

#[test]
fn o1_e2ee_bundle_roundtrip_opacity_and_config_isolation() {
    let tmp = TempDir::new().unwrap();
    let ws_a = tmp.path().join("ws_a");
    let ws_b = tmp.path().join("ws_b");
    let ks_a = tmp.path().join("ks_a");
    let ks_b = tmp.path().join("ks_b");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();

    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "allowlist",
                "add",
                "echo",
                "--prefix",
                "MACHINE_A_ONLY_ALLOWLIST_MARKER",
            ],
        ),
        "allowlist A",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "machine init A",
    );
    let canary = "SECRET_CANARY_PAYLOAD_SLICE24_E2EE";
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", canary]), "goal A");

    let bundle_path = tmp.path().join("bundle_a.arlogsync");
    let export_json = assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "sync",
                "export",
                "--out",
                bundle_path.to_str().unwrap(),
                "--json",
            ],
        ),
        "sync export A",
    );
    let export_val: Value = serde_json::from_str(&export_json).unwrap();
    assert_eq!(export_val["sender_machine_id"], "desktop");
    assert_eq!(export_val["events"], 1);

    // Raw bundle must be opaque E2EE ciphertext with ARLOGBN2 magic and zero plaintext/config leaks.
    let raw_bundle = fs::read(&bundle_path).unwrap();
    assert!(raw_bundle.starts_with(SYNC_BUNDLE_MAGIC));
    assert!(
        !raw_bundle
            .windows(canary.len())
            .any(|w| w == canary.as_bytes()),
        "encrypted bundle leaked plaintext event canary"
    );
    let allowlist_marker = b"MACHINE_A_ONLY_ALLOWLIST_MARKER";
    assert!(
        !raw_bundle
            .windows(allowlist_marker.len())
            .any(|w| w == allowlist_marker),
        "encrypted bundle leaked local config allowlist"
    );

    // Machine B has completely distinct local config.json (allowlist + require_local_env_proof).
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["allowlist", "add", "cargo", "--prefix", "test"],
        ),
        "allowlist B",
    );
    let config_b_path = ws_b.join(".arlog").join("config.json");
    let mut cfg_val: Value = serde_json::from_slice(&fs::read(&config_b_path).unwrap()).unwrap();
    cfg_val["require_local_env_proof"] = Value::Bool(true);
    fs::write(&config_b_path, serde_json::to_vec_pretty(&cfg_val).unwrap()).unwrap();
    let config_b_before = fs::read(&config_b_path).unwrap();

    let token = export_recovery(&ws_a, &ks_a);
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["key", "import-recovery", "--token", &token]),
        "import recovery B",
    );
    let import_json = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "import",
                "--in",
                bundle_path.to_str().unwrap(),
                "--json",
            ],
        ),
        "sync import B",
    );
    let import_val: Value = serde_json::from_str(&import_json).unwrap();
    assert_eq!(import_val["applied"], true);
    assert_eq!(import_val["dry_run"], false);

    // Verify full chain + signatures on Machine B and byte-for-byte local config isolation.
    assert_ok(&run_arlog(&ws_b, &ks_b, &["verify"]), "verify B");
    let status_b = assert_ok(&run_arlog(&ws_b, &ks_b, &["status", "--json"]), "status B");
    let state_b: SessionState = serde_json::from_str(&status_b).unwrap();
    assert_eq!(state_b.current_goal.as_deref(), Some(canary));
    assert_eq!(
        fs::read(&config_b_path).unwrap(),
        config_b_before,
        "local .arlog/config.json must never be overwritten by sync"
    );
}

#[test]
fn o2_tamper_wrong_key_oversize_and_symlink_fail_closed() {
    let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();

    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Goal 3 on A"]),
        "goal 3 A",
    );
    let bundle_path = root.path().join("valid.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", bundle_path.to_str().unwrap()],
        ),
        "export valid",
    );
    let valid_bytes = fs::read(&bundle_path).unwrap();
    let parsed = parse_sync_bundle_envelope(&valid_bytes).expect("parse valid");
    let header_end = parsed.aad.len();

    // 1. Flip 1 bit in magic -> fails closed.
    let mut bad_magic = valid_bytes.clone();
    bad_magic[0] ^= 0x01;
    let p_magic = root.path().join("bad_magic.arlogsync");
    fs::write(&p_magic, &bad_magic).unwrap();
    let out = run_arlog(
        &ws_b,
        &ks_b,
        &["sync", "import", "--in", p_magic.to_str().unwrap()],
    );
    assert!(!out.status.success());

    // 2. Flip 1 bit in AAD header (kdf_salt) -> fails closed (Ed25519 sig + AEAD AAD).
    let mut bad_aad = valid_bytes.clone();
    bad_aad[12] ^= 0x80;
    let p_aad = root.path().join("bad_aad.arlogsync");
    fs::write(&p_aad, &bad_aad).unwrap();
    let out = run_arlog(
        &ws_b,
        &ks_b,
        &["sync", "import", "--in", p_aad.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(3));

    // 3. Flip 1 bit in Ed25519 signature -> fails closed with EXIT_INTEGRITY (3).
    let mut bad_sig = valid_bytes.clone();
    bad_sig[header_end + 5] ^= 0x40;
    let p_sig = root.path().join("bad_sig.arlogsync");
    fs::write(&p_sig, &bad_sig).unwrap();
    let out = run_arlog(
        &ws_b,
        &ks_b,
        &["sync", "import", "--in", p_sig.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(3));

    // 4. Flip 1 bit in ciphertext -> fails closed with EXIT_INTEGRITY (3).
    let mut bad_ct = valid_bytes.clone();
    let last = bad_ct.len() - 1;
    bad_ct[last] ^= 0x01;
    let p_ct = root.path().join("bad_ct.arlogsync");
    fs::write(&p_ct, &bad_ct).unwrap();
    let out = run_arlog(
        &ws_b,
        &ks_b,
        &["sync", "import", "--in", p_ct.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(3));

    // 5. Trailing garbage byte -> fails closed.
    let mut trailing = valid_bytes.clone();
    trailing.push(0xAA);
    let p_trail = root.path().join("trailing.arlogsync");
    fs::write(&p_trail, &trailing).unwrap();
    let out = run_arlog(
        &ws_b,
        &ks_b,
        &["sync", "import", "--in", p_trail.to_str().unwrap()],
    );
    assert!(!out.status.success());

    // 6. Wrong workspace master key -> fails closed with SyncCryptoError.
    let wrong_key = Zeroizing::new([0x55u8; 32]);
    let store_b = FileStore::new(&ws_b, Blake3Hasher, SystemClock::new());
    let reg_b = store_b.load_machine_registry().unwrap().unwrap();
    let err = open_and_verify_sync_bundle(&valid_bytes, Some(&reg_b), &wrong_key)
        .expect_err("wrong key must fail");
    assert!(matches!(err, ArlogError::SyncCryptoError { .. }));

    // 7. Oversized bundle (> 64 MiB sparse file) -> fails closed before allocating.
    let oversize_path = root.path().join("oversize.arlogsync");
    let f = File::create(&oversize_path).unwrap();
    f.set_len((MAX_SYNC_BUNDLE_BYTES as u64) + 1).unwrap();
    drop(f);
    let out = run_arlog(
        &ws_b,
        &ks_b,
        &["sync", "import", "--in", oversize_path.to_str().unwrap()],
    );
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("exceeds limit"),
        "expected size limit error, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 8. Symlink --in and --out fail closed on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_in = root.path().join("sym_in.arlogsync");
        symlink(&bundle_path, &sym_in).unwrap();
        let out = run_arlog(
            &ws_b,
            &ks_b,
            &["sync", "import", "--in", sym_in.to_str().unwrap()],
        );
        assert_eq!(out.status.code(), Some(2));

        let sym_out = root.path().join("sym_out.arlogsync");
        symlink(&bundle_path, &sym_out).unwrap();
        let out = run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", sym_out.to_str().unwrap()],
        );
        assert_eq!(out.status.code(), Some(2));
    }

    // Machine B state must remain completely unmutated at seq 2.
    let state_b = store_b.load_state(DEFAULT_BRANCH).unwrap();
    assert_eq!(state_b.last_seq, 2);
    assert_ok(&run_arlog(&ws_b, &ks_b, &["verify"]), "verify B intact");
}

#[test]
fn o3_untrusted_revoked_sender_and_monotonic_revocation() {
    let tmp = TempDir::new().unwrap();
    let ws_a = tmp.path().join("ws_a");
    let ws_b = tmp.path().join("ws_b");
    let ks_a = tmp.path().join("ks_a");
    let ks_b = tmp.path().join("ks_b");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();

    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "init desktop",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Base goal"]),
        "goal base",
    );
    let token = export_recovery(&ws_a, &ks_a);
    let init_bundle = tmp.path().join("a0.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", init_bundle.to_str().unwrap()],
        ),
        "export a0",
    );

    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["key", "import-recovery", "--token", &token]),
        "import token B",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["sync", "import", "--in", init_bundle.to_str().unwrap()],
        ),
        "import a0 on B",
    );
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["machine", "init", "--id", "laptop"]),
        "init laptop",
    );
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["goal", "From untrusted laptop"]),
        "goal B",
    );
    let b_bundle = tmp.path().join("b1.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["sync", "export", "--out", b_bundle.to_str().unwrap()],
        ),
        "export b1",
    );

    // 1. Untrusted sender `laptop` must fail closed on A before explicit trust.
    let out = run_arlog(
        &ws_a,
        &ks_a,
        &["sync", "import", "--in", b_bundle.to_str().unwrap()],
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "untrusted sender must fail with EXIT_INTEGRITY"
    );

    // 2. Trust `laptop`, then import succeeds.
    let pub_b = machine_pubkey(&ws_b, &ks_b, "laptop");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["machine", "trust", "--id", "laptop", "--pubkey", &pub_b],
        ),
        "trust laptop",
    );
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "import", "--in", b_bundle.to_str().unwrap()],
        ),
        "import b1 after trust",
    );

    // 3. Export a pre-revocation bundle from A (while `laptop` is active).
    let pre_revoke_bundle = tmp.path().join("a_pre_revoke.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "sync",
                "export",
                "--out",
                pre_revoke_bundle.to_str().unwrap(),
            ],
        ),
        "export pre-revoke",
    );

    // 4. Revoke `laptop` on A.
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "revoke",
                "--id",
                "laptop",
                "--reason",
                "device retired",
            ],
        ),
        "revoke laptop",
    );

    // 5. New bundle signed by revoked `laptop` fails closed on A.
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["goal", "After revoke"]),
        "goal B2",
    );
    let b2_bundle = tmp.path().join("b2.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["sync", "export", "--out", b2_bundle.to_str().unwrap()],
        ),
        "export b2",
    );
    let out = run_arlog(
        &ws_a,
        &ks_a,
        &["sync", "import", "--in", b2_bundle.to_str().unwrap()],
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "revoked sender must fail with EXIT_INTEGRITY"
    );

    // 6. Importing older pre-revocation bundle signed by active `desktop` must NOT un-revoke `laptop`!
    // (Note: pre_revoke_bundle contains seq 2 authored by `laptop`, which is now revoked in A's registry,
    // so event attestation fails closed on revoked signer — AND let's also verify a fresh A bundle
    // cannot un-revoke on a peer via monotonic merge!)
    let store_a = FileStore::new(&ws_a, Blake3Hasher, SystemClock::new());
    let reg_a = store_a.load_machine_registry().unwrap().unwrap();
    assert!(reg_a.machines["laptop"].is_revoked());

    // Syncing A's revocation forward to B propagates revocation monotonically; re-importing an older
    // active registry never reverts it.
    let mut reg_check = reg_a.clone();
    let store_b = FileStore::new(&ws_b, Blake3Hasher, SystemClock::new());
    let reg_b_active = store_b.load_machine_registry().unwrap().unwrap();
    assert!(!reg_b_active.machines["laptop"].is_revoked());
    let changed = reg_check.merge_monotonic(&reg_b_active).unwrap();
    assert_eq!(changed, 0);
    assert!(reg_check.machines["laptop"].is_revoked());
}

#[test]
fn o4_linear_fast_forward_local_ahead_and_idempotency() {
    let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();

    // A appends seq 3 and seq 4 linearly.
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "Goal 3"]), "goal 3");
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "Goal 4"]), "goal 4");
    let bundle_4 = root.path().join("a_seq4.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", bundle_4.to_str().unwrap()],
        ),
        "export seq4",
    );

    // First import on B: FastForward 2 -> 4.
    let out1 = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "import",
                "--in",
                bundle_4.to_str().unwrap(),
                "--json",
            ],
        ),
        "import seq4 #1",
    );
    let rep1: Value = serde_json::from_str(&out1).unwrap();
    assert_eq!(rep1["applied"], true);
    assert_eq!(rep1["outcomes"][0]["outcome"]["kind"], "fast_forward");
    assert_eq!(rep1["outcomes"][0]["outcome"]["from_seq"], 2);
    assert_eq!(rep1["outcomes"][0]["outcome"]["to_seq"], 4);
    assert_ok(&run_arlog(&ws_b, &ks_b, &["verify"]), "verify B after ff");

    // Second import of exact same bundle: idempotent UpToDate (applied: false).
    let out2 = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "import",
                "--in",
                bundle_4.to_str().unwrap(),
                "--json",
            ],
        ),
        "import seq4 #2",
    );
    let rep2: Value = serde_json::from_str(&out2).unwrap();
    assert_eq!(rep2["applied"], false);
    assert_eq!(rep2["outcomes"][0]["outcome"]["kind"], "up_to_date");

    // B appends seq 5 locally, then imports A's older seq-4 bundle -> LocalAhead (no mutation).
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["goal", "Local goal 5"]),
        "goal 5 B",
    );
    let out3 = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "import",
                "--in",
                bundle_4.to_str().unwrap(),
                "--json",
            ],
        ),
        "import older seq4 on B",
    );
    let rep3: Value = serde_json::from_str(&out3).unwrap();
    assert_eq!(rep3["applied"], false);
    assert_eq!(rep3["outcomes"][0]["outcome"]["kind"], "local_ahead");
    assert_eq!(rep3["outcomes"][0]["outcome"]["local_seq"], 5);
    assert_eq!(rep3["outcomes"][0]["outcome"]["remote_seq"], 4);

    let store_b = FileStore::new(&ws_b, Blake3Hasher, SystemClock::new());
    let state_b = store_b.load_state(DEFAULT_BRANCH).unwrap();
    assert_eq!(state_b.last_seq, 5);
    assert_eq!(state_b.current_goal.as_deref(), Some("Local goal 5"));
}

#[test]
fn o5_offline_divergence_autofork_preserves_hashes_and_accepts_appends() {
    let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();

    // Divergent offline writes after shared seq 2.
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "Desktop 3A"]), "goal 3A");
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "Desktop 4A"]), "goal 4A");

    assert_ok(&run_arlog(&ws_b, &ks_b, &["goal", "Laptop 3B"]), "goal 3B");
    assert_ok(&run_arlog(&ws_b, &ks_b, &["goal", "Laptop 4B"]), "goal 4B");

    let store_b = FileStore::new(&ws_b, Blake3Hasher, SystemClock::new());
    let b_events_before = store_b.read_all(DEFAULT_BRANCH).unwrap();
    assert_eq!(b_events_before.len(), 4);
    let orig_3b_hash = b_events_before[2].hash.clone();
    let orig_3b_sig = b_events_before[2].attestation.clone();
    let orig_4b_hash = b_events_before[3].hash.clone();
    let orig_4b_sig = b_events_before[3].attestation.clone();

    let bundle_a = root.path().join("a_div.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", bundle_a.to_str().unwrap()],
        ),
        "export A div",
    );

    let import_json = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "import",
                "--in",
                bundle_a.to_str().unwrap(),
                "--json",
            ],
        ),
        "import A div on B",
    );
    let rep: Value = serde_json::from_str(&import_json).unwrap();
    assert_eq!(rep["applied"], true);
    let outcome = &rep["outcomes"][0]["outcome"];
    assert_eq!(outcome["kind"], "auto_forked");
    assert_eq!(outcome["divergence_seq"], 3);
    assert_eq!(outcome["local_tip_seq"], 4);
    assert_eq!(outcome["remote_tip_seq"], 4);
    let fork_branch = outcome["fork_branch"].as_str().unwrap().to_owned();
    assert_eq!(fork_branch, "main--div-laptop-3");

    // Verify `main` matches A and passes `arlog verify`.
    assert_ok(&run_arlog(&ws_b, &ks_b, &["verify"]), "verify B main");
    let main_state = store_b.load_state(DEFAULT_BRANCH).unwrap();
    assert_eq!(main_state.current_goal.as_deref(), Some("Desktop 4A"));

    // Verify auto-fork preserves original hashes & Ed25519 signatures bit-for-bit and passes `arlog verify`.
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["--branch", &fork_branch, "verify"]),
        "verify B autofork",
    );
    let fork_events = store_b.read_all(&fork_branch).unwrap();
    assert_eq!(fork_events.len(), 4);
    assert_eq!(fork_events[2].hash, orig_3b_hash);
    assert_eq!(fork_events[2].attestation, orig_3b_sig);
    assert_eq!(fork_events[2].branch, "main");
    assert_eq!(fork_events[3].hash, orig_4b_hash);
    assert_eq!(fork_events[3].attestation, orig_4b_sig);
    assert_eq!(fork_events[3].branch, "main");

    // Verify new appends directly onto the auto-fork branch succeed and pass `arlog verify`.
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "--branch",
                &fork_branch,
                "goal",
                "Continued on autofork seq 5",
            ],
        ),
        "append seq 5 on autofork",
    );
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["--branch", &fork_branch, "verify"]),
        "verify autofork after seq 5",
    );
    let fork_events_after = store_b.read_all(&fork_branch).unwrap();
    assert_eq!(fork_events_after.len(), 5);
    assert_eq!(fork_events_after[4].branch, fork_branch);

    // Re-importing the exact same bundle is idempotent (no duplicate fork).
    let branches_before = store_b.list_branches().unwrap();
    let reimport = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "import",
                "--in",
                bundle_a.to_str().unwrap(),
                "--json",
            ],
        ),
        "reimport A div",
    );
    let re_rep: Value = serde_json::from_str(&reimport).unwrap();
    assert_eq!(re_rep["applied"], false);
    assert_eq!(store_b.list_branches().unwrap(), branches_before);
}

#[test]
fn o5_root_divergence_at_seq_1_autoforks_cleanly() {
    let tmp = TempDir::new().unwrap();
    let ws_a = tmp.path().join("ws_a");
    let ws_b = tmp.path().join("ws_b");
    let ks_a = tmp.path().join("ks_a");
    let ks_b = tmp.path().join("ks_b");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();

    // Both start from the exact same empty session (0 events on main).
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "init desktop",
    );
    let token = export_recovery(&ws_a, &ks_a);
    let empty_bundle = tmp.path().join("empty.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", empty_bundle.to_str().unwrap()],
        ),
        "export empty",
    );

    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["key", "import-recovery", "--token", &token]),
        "import token B",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["sync", "import", "--in", empty_bundle.to_str().unwrap()],
        ),
        "import empty on B",
    );
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["machine", "init", "--id", "laptop"]),
        "init laptop",
    );

    // Diverge right at seq 1 (lcp == 0).
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Root A seq 1"]),
        "goal A1",
    );
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["goal", "Root B seq 1"]),
        "goal B1",
    );

    let bundle_a1 = tmp.path().join("a1.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", bundle_a1.to_str().unwrap()],
        ),
        "export a1",
    );
    let out = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "import",
                "--in",
                bundle_a1.to_str().unwrap(),
                "--json",
            ],
        ),
        "import a1 on B",
    );
    let rep: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rep["outcomes"][0]["outcome"]["kind"], "auto_forked");
    assert_eq!(rep["outcomes"][0]["outcome"]["divergence_seq"], 1);
    let fork_branch = rep["outcomes"][0]["outcome"]["fork_branch"]
        .as_str()
        .unwrap();
    assert_eq!(fork_branch, "main--div-laptop-1");

    assert_ok(&run_arlog(&ws_b, &ks_b, &["verify"]), "verify B main");
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["--branch", fork_branch, "verify"]),
        "verify B root autofork",
    );
}

#[test]
fn o5_repeated_divergence_collision_and_64b_branch_name() {
    // 1. Unit oracle: 64-byte base branch + 64-byte machine_id + repeated collisions + u64::MAX.
    let long_branch = "a".repeat(MAX_BRANCH_NAME_BYTES);
    let long_machine = "m".repeat(MAX_BRANCH_NAME_BYTES);
    let mut taken = BTreeSet::new();
    for i in 0..10 {
        let name = derive_autofork_branch_name(&long_branch, &long_machine, 42, &taken)
            .expect("derive bounded collision-free fork name");
        assert!(
            name.len() <= MAX_BRANCH_NAME_BYTES,
            "name `{name}` exceeded 64B"
        );
        validate_branch_name(&name).expect("valid branch name");
        assert!(taken.insert(name.clone()), "collision on iteration {i}");
    }
    let max_seq_name = derive_autofork_branch_name(&long_branch, &long_machine, u64::MAX, &taken)
        .expect("u64::MAX seq fork name");
    assert!(max_seq_name.len() <= MAX_BRANCH_NAME_BYTES);
    validate_branch_name(&max_seq_name).expect("valid max_seq branch name");

    // 2. End-to-end repeated divergence at the exact same div_seq creates `-2` without overwriting.
    let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();

    // First divergence at seq 3: create `main--div-laptop-3` by diverging and importing A's first bundle.
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "A3-v1"]), "A3-v1");
    assert_ok(&run_arlog(&ws_b, &ks_b, &["goal", "B3-v1"]), "B3-v1");
    let b1 = root.path().join("div1.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", b1.to_str().unwrap()],
        ),
        "export div1",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["sync", "import", "--in", b1.to_str().unwrap()],
        ),
        "import div1",
    );

    // Second divergence at seq 4: both A and B write different seq 4.
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "A4-v2"]), "A4-v2");
    assert_ok(&run_arlog(&ws_b, &ks_b, &["goal", "B4-v2"]), "B4-v2");
    // Pre-occupy `main--div-laptop-4` on B via manual fork so collision suffix `-2` is exercised!
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["fork", "--at", "2", "--name", "main--div-laptop-4"],
        ),
        "occupy collision name",
    );
    let b2 = root.path().join("div2.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", b2.to_str().unwrap()],
        ),
        "export div2",
    );
    let out = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["sync", "import", "--in", b2.to_str().unwrap(), "--json"],
        ),
        "import div2",
    );
    let rep: Value = serde_json::from_str(&out).unwrap();
    let fork_branch = rep["outcomes"][0]["outcome"]["fork_branch"]
        .as_str()
        .unwrap();
    assert_eq!(fork_branch, "main--div-laptop-4-2");
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["--branch", "main--div-laptop-4", "verify"]),
        "original occupied branch intact",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["--branch", "main--div-laptop-4-2", "verify"],
        ),
        "collision-suffixed branch verified",
    );
}

#[test]
fn o5_child_fork_anchored_on_divergent_tail_is_reparented() {
    let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();

    // Diverge after seq 2; Machine B creates child fork `feat-local` at seq 4 on its divergent tail!
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "A seq 3"]), "A3");
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "A seq 4"]), "A4");

    assert_ok(&run_arlog(&ws_b, &ks_b, &["goal", "B seq 3"]), "B3");
    assert_ok(&run_arlog(&ws_b, &ks_b, &["goal", "B seq 4"]), "B4");
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["fork", "--at", "4", "--name", "feat-local"]),
        "fork feat-local on B",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["--branch", "feat-local", "goal", "Feat seq 5"],
        ),
        "feat seq 5",
    );

    let bundle_a = root.path().join("a_child.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", bundle_a.to_str().unwrap()],
        ),
        "export A",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["sync", "import", "--in", bundle_a.to_str().unwrap()],
        ),
        "import A on B",
    );

    // All three branches MUST pass full `arlog verify`!
    assert_ok(&run_arlog(&ws_b, &ks_b, &["verify"]), "verify main");
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["--branch", "main--div-laptop-3", "verify"]),
        "verify autofork",
    );
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["--branch", "feat-local", "verify"]),
        "verify reparented child fork",
    );

    let store_b = FileStore::new(&ws_b, Blake3Hasher, SystemClock::new());
    let feat_events = store_b.read_all("feat-local").unwrap();
    assert_eq!(feat_events.len(), 5);
    assert_eq!(feat_events[4].branch, "feat-local");
}

#[test]
fn o6_dry_run_and_halted_branch_fail_closed() {
    let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();

    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "A seq 3"]), "A3");
    let bundle_a = root.path().join("a3.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", bundle_a.to_str().unwrap()],
        ),
        "export A3",
    );

    // 1. --dry-run plans FastForward without touching disk.
    let dry_json = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "import",
                "--in",
                bundle_a.to_str().unwrap(),
                "--dry-run",
                "--json",
            ],
        ),
        "dry-run import",
    );
    let dry_rep: Value = serde_json::from_str(&dry_json).unwrap();
    assert_eq!(dry_rep["dry_run"], true);
    assert_eq!(dry_rep["applied"], false);
    assert_eq!(dry_rep["outcomes"][0]["outcome"]["kind"], "fast_forward");

    let store_b = FileStore::new(&ws_b, Blake3Hasher, SystemClock::new());
    assert_eq!(store_b.load_state(DEFAULT_BRANCH).unwrap().last_seq, 2);

    // 2. Halt local `main` branch -> sync import must fail closed with EXIT_INTEGRITY (3).
    let (sid_b, _) = store_b.active_session_and_branch().unwrap();
    let state_path = ws_b
        .join(".arlog")
        .join("sessions")
        .join(&sid_b)
        .join("branches")
        .join(DEFAULT_BRANCH)
        .join("state.json");
    let mut state: SessionState = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    state.halted = true;
    state.halt_reason = Some("simulated halt".to_owned());
    fs::write(&state_path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();

    let out = run_arlog(
        &ws_b,
        &ks_b,
        &["sync", "import", "--in", bundle_a.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(3), "halted branch must fail closed");
    let state_after: SessionState =
        serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    assert!(state_after.halted);
    assert_eq!(state_after.last_seq, 2);
}

#[test]
fn o7_legacy_meta_compat_and_session_rollover_head_advance() {
    // 1. Legacy v1.0-v1.4 BranchMeta JSON without relocation fields round-trips identically.
    let legacy_json = r#"{
        "session_id": "2026-12-09-001",
        "branch": "main",
        "parent_branch": null,
        "fork_seq": null,
        "anchor_hash": "GENESIS"
    }"#;
    let parsed: BranchMeta = serde_json::from_str(legacy_json).expect("legacy BranchMeta");
    assert_eq!(parsed.relocated_from_branch, None);
    assert_eq!(parsed.relocated_through_seq, None);
    parsed.validate().expect("valid legacy meta");
    let re_json = serde_json::to_string(&parsed).unwrap();
    assert!(!re_json.contains("relocated_from_branch"));
    assert!(!re_json.contains("relocated_through_seq"));

    // 2. Session rollover on A advances HEAD cleanly on B upon import.
    let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();
    let store_a = FileStore::new(&ws_a, Blake3Hasher, SystemClock::new());
    let store_b = FileStore::new(&ws_b, Blake3Hasher, SystemClock::new());
    let (old_sid, _) = store_b.active_session_and_branch().unwrap();

    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["session", "new", "--carry-open"]),
        "session rollover A",
    );
    let (new_sid, _) = store_a.active_session_and_branch().unwrap();
    assert_ne!(new_sid, old_sid);

    let bundle_roll = root.path().join("rollover.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", bundle_roll.to_str().unwrap()],
        ),
        "export rollover",
    );
    let out = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "import",
                "--in",
                bundle_roll.to_str().unwrap(),
                "--json",
            ],
        ),
        "import rollover on B",
    );
    let rep: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(rep["new_head"]["session_id"], new_sid);
    let (b_sid_after, _) = store_b.active_session_and_branch().unwrap();
    assert_eq!(b_sid_after, new_sid);
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["verify"]),
        "verify B rolled session",
    );
}

#[test]
fn o8_passphrase_locked_keystore_sync_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let ws_a = tmp.path().join("ws_a");
    let ws_b = tmp.path().join("ws_b");
    let ks_a = tmp.path().join("ks_a");
    let ks_b = tmp.path().join("ks_b");
    fs::create_dir_all(&ws_a).unwrap();
    fs::create_dir_all(&ws_b).unwrap();

    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "machine",
                "init",
                "--id",
                "desktop",
                "--passphrase",
                "correct-horse-battery",
            ],
        ),
        "init A locked",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["goal", "Encrypted locked goal"]),
        "goal A",
    );

    let bundle_path = tmp.path().join("locked.arlogsync");
    // Export without passphrase fails closed.
    let bad = run_arlog(
        &ws_a,
        &ks_a,
        &["sync", "export", "--out", bundle_path.to_str().unwrap()],
    );
    assert!(!bad.status.success());

    // Export with correct passphrase succeeds.
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "sync",
                "export",
                "--out",
                bundle_path.to_str().unwrap(),
                "--passphrase",
                "correct-horse-battery",
            ],
        ),
        "export locked",
    );

    // Export recovery token and import locked into B.
    let token = assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "key",
                "export-recovery",
                "--passphrase",
                "correct-horse-battery",
            ],
        ),
        "export recovery",
    )
    .trim()
    .to_owned();

    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "key",
                "import-recovery",
                "--token",
                &token,
                "--lock-passphrase",
                "laptop-pass-123",
            ],
        ),
        "import recovery locked B",
    );

    // Wrong passphrase on import fails closed.
    let bad_imp = run_arlog(
        &ws_b,
        &ks_b,
        &[
            "sync",
            "import",
            "--in",
            bundle_path.to_str().unwrap(),
            "--passphrase",
            "wrong-pass",
        ],
    );
    assert!(!bad_imp.status.success());

    // Correct passphrase on import succeeds.
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "import",
                "--in",
                bundle_path.to_str().unwrap(),
                "--passphrase",
                "laptop-pass-123",
            ],
        ),
        "import locked B",
    );
    assert_ok(&run_arlog(&ws_b, &ks_b, &["verify"]), "verify locked B");

    // Verify `seal_sync_bundle` rejects oversized or invalid payloads cleanly via direct API too.
    let store_a = FileStore::new(&ws_a, Blake3Hasher, SystemClock::new());
    let ks = FileKeystore::open_for_workspace(ks_a, &ws_a).unwrap();
    let signer = ks.load_device_signer().unwrap();
    let payload = store_a.export_sync_payload().unwrap();
    let pass = Zeroizing::new("correct-horse-battery".to_owned());
    let mkey = ks
        .load_workspace_key(&payload.workspace_id, Some(&pass))
        .unwrap();
    let (hdr, wire) = seal_sync_bundle(
        &payload,
        &mkey,
        &signer,
        "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
        "2026-12-09T10:00:00Z".to_owned(),
    )
    .unwrap();
    assert_eq!(hdr.workspace_id, payload.workspace_id);
    assert!(wire.len() <= MAX_SYNC_BUNDLE_BYTES);
    assert!(parse_sync_bundle_envelope(&wire[..10]).is_err());
    assert!(
        BranchMeta {
            session_id: "2026-12-09-001".to_owned(),
            parent_session: None,
            branch: "main".to_owned(),
            parent_branch: None,
            fork_seq: None,
            anchor_hash: GENESIS_HASH.to_owned(),
            relocated_from_branch: Some("other".to_owned()),
            relocated_through_seq: None,
        }
        .validate()
        .is_err()
    );
}

#[test]
fn redteam_high1_many_child_forks_no_memory_amplification() {
    let hasher = Blake3Hasher;
    let verifier = Ed25519SignatureVerifier;
    let signer = Ed25519EventSigner::from_seed("desktop".to_owned(), Zeroizing::new([7u8; 32]))
        .expect("signer");
    let ws_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned();
    let mut reg = MachineRegistry::new(ws_id.clone());
    reg.enroll(MachineRecord {
        machine_id: "desktop".to_owned(),
        key_id: signer.key_id().to_owned(),
        public_key: signer.public_key_b64(),
        label: None,
        enrolled_at: "2026-12-09T00:00:00Z".to_owned(),
        revoked_at: None,
        revoke_reason: None,
    })
    .unwrap();

    let sid = "2026-12-09-001".to_owned();
    let mut main_events = Vec::with_capacity(2_000);
    let mut prev = GENESIS_HASH.to_owned();
    for seq in 1..=2_000u64 {
        let mut ev = Event {
            schema_version: SCHEMA_VERSION_V1,
            id: format!("01ARZ3NDEKTSV4RRFFQ6{:06}", seq),
            seq,
            ts: "2026-12-09T00:00:00Z".to_owned(),
            session: sid.clone(),
            branch: DEFAULT_BRANCH.to_owned(),
            actor: "dev".to_owned(),
            model_id: None,
            machine_id: Some("desktop".to_owned()),
            attestation: None,
            prev_hash: prev,
            hash: String::new(),
            detail: EventDetail::Intent {
                goal: "g".to_owned(),
                cleared: false,
            },
        };
        ev.hash = hasher.compute_event_hash(&ev).unwrap();
        ev.attestation = signer.sign_event(&ev).unwrap();
        prev = ev.hash.clone();
        main_events.push(ev);
    }

    let mut branches = BTreeMap::new();
    branches.insert(
        DEFAULT_BRANCH.to_owned(),
        SyncBranchSnapshot {
            meta: BranchMeta {
                session_id: sid.clone(),
                parent_session: None,
                branch: DEFAULT_BRANCH.to_owned(),
                parent_branch: None,
                fork_seq: None,
                anchor_hash: GENESIS_HASH.to_owned(),
                relocated_from_branch: None,
                relocated_through_seq: None,
            },
            events: main_events,
        },
    );
    for idx in 1..=200u32 {
        let bname = format!("fork-{idx:03}");
        branches.insert(
            bname.clone(),
            SyncBranchSnapshot {
                meta: BranchMeta {
                    session_id: sid.clone(),
                    parent_session: None,
                    branch: bname,
                    parent_branch: Some(DEFAULT_BRANCH.to_owned()),
                    fork_seq: Some(2_000),
                    anchor_hash: prev.clone(),
                    relocated_from_branch: None,
                    relocated_through_seq: None,
                },
                events: Vec::new(),
            },
        );
    }

    let mut sessions = BTreeMap::new();
    sessions.insert(
        sid.clone(),
        SyncSessionSnapshot {
            session_id: sid.clone(),
            branches,
        },
    );
    let incoming = SyncBundlePayload {
        schema_version: SCHEMA_VERSION_V1,
        workspace_id: ws_id,
        head: SyncHeadPointer {
            session_id: sid.clone(),
            default_branch: DEFAULT_BRANCH.to_owned(),
        },
        machines: reg,
        sessions,
    };
    let local = LocalWorkspaceSnapshot {
        head: SyncHeadPointer {
            session_id: "2026-12-09-000".to_owned(),
            default_branch: DEFAULT_BRANCH.to_owned(),
        },
        machines: None,
        sessions: BTreeMap::new(),
    };

    let plan = plan_sync_import(
        &local,
        &incoming,
        "desktop",
        Some("laptop"),
        &hasher,
        &verifier,
    )
    .expect("200 child forks of 2000-event root must plan cleanly without OOM");
    assert_eq!(plan.new_branches.len(), 201);
    for bw in &plan.new_branches {
        assert_eq!(bw.rebuilt_state.last_seq, 2_000);
        assert_eq!(bw.rebuilt_state.last_hash, prev);
    }
}

#[test]
fn redteam_high2_colliding_parent_and_child_forks_and_grandchild_ceiling() {
    // Variant A (empty colliding child fork `feat`) and Variant B (non-empty colliding child fork `feat`).
    for non_empty_child in [false, true] {
        let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();

        assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "A3"]), "A3");
        assert_ok(
            &run_arlog(&ws_a, &ks_a, &["fork", "--at", "3", "--name", "feat"]),
            "A fork feat",
        );
        if non_empty_child {
            assert_ok(
                &run_arlog(&ws_a, &ks_a, &["--branch", "feat", "goal", "A feat 4"]),
                "A feat 4",
            );
        }

        assert_ok(&run_arlog(&ws_b, &ks_b, &["goal", "B3"]), "B3");
        assert_ok(
            &run_arlog(&ws_b, &ks_b, &["fork", "--at", "3", "--name", "feat"]),
            "B fork feat",
        );
        if non_empty_child {
            assert_ok(
                &run_arlog(&ws_b, &ks_b, &["--branch", "feat", "goal", "B feat 4"]),
                "B feat 4",
            );
        }

        let bundle = root.path().join("collide.arlogsync");
        assert_ok(
            &run_arlog(
                &ws_a,
                &ks_a,
                &["sync", "export", "--out", bundle.to_str().unwrap()],
            ),
            "export A",
        );
        assert_ok(
            &run_arlog(
                &ws_b,
                &ks_b,
                &["sync", "import", "--in", bundle.to_str().unwrap()],
            ),
            "import colliding parent+child",
        );

        assert_ok(&run_arlog(&ws_b, &ks_b, &["verify"]), "verify main");
        assert_ok(
            &run_arlog(&ws_b, &ks_b, &["--branch", "main--div-laptop-3", "verify"]),
            "verify main autofork",
        );
        assert_ok(
            &run_arlog(&ws_b, &ks_b, &["--branch", "feat", "verify"]),
            "verify feat",
        );
        assert_ok(
            &run_arlog(&ws_b, &ks_b, &["--branch", "feat--div-laptop-3", "verify"]),
            "verify feat autofork",
        );
    }

    // Regression for `recovery.rs`: grandchild forked at `fork_seq (2) < parent.fork_seq (3)`.
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let ks = tmp.path().join("ks");
    fs::create_dir_all(&ws).unwrap();
    assert_ok(&run_arlog(&ws, &ks, &["init", "--no-mcp-json"]), "init");
    assert_ok(&run_arlog(&ws, &ks, &["goal", "m1"]), "m1");
    assert_ok(&run_arlog(&ws, &ks, &["goal", "m2"]), "m2");
    assert_ok(&run_arlog(&ws, &ks, &["goal", "m3"]), "m3");
    assert_ok(
        &run_arlog(&ws, &ks, &["fork", "--at", "3", "--name", "branch-b"]),
        "fork b at 3",
    );
    assert_ok(
        &run_arlog(&ws, &ks, &["--branch", "branch-b", "goal", "b4"]),
        "b4",
    );
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &[
                "--branch", "branch-b", "fork", "--at", "2", "--name", "branch-c",
            ],
        ),
        "fork c from b at 2",
    );
    assert_ok(
        &run_arlog(&ws, &ks, &["--branch", "branch-c", "goal", "c3"]),
        "c3",
    );
    assert_ok(
        &run_arlog(&ws, &ks, &["--branch", "branch-c", "verify"]),
        "verify grandchild branch-c with fork_seq < parent.fork_seq",
    );
}

#[test]
fn redteam_high3_oversized_fast_forward_event_rejected_before_any_mutation() {
    let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();

    let store_a = FileStore::new(&ws_a, Blake3Hasher, SystemClock::new());
    let mut payload = store_a
        .export_sync_payload_verified(&Ed25519SignatureVerifier)
        .unwrap();
    let sid = payload.head.session_id.clone();

    let ks = FileKeystore::open_for_workspace(ks_a.clone(), &ws_a).unwrap();
    let signer = ks.load_device_signer().unwrap();
    let master_key = ks.load_workspace_key(&payload.workspace_id, None).unwrap();

    // Add a new remote branch AND an oversized (> 64 KiB) Intent event on `main` (FastForward).
    let sess = payload.sessions.get_mut(&sid).unwrap();
    let tip = sess.branches[DEFAULT_BRANCH].events.last().unwrap().clone();
    let mut huge_ev = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5HUG".to_owned(),
        seq: tip.seq + 1,
        ts: "2026-12-09T10:00:00Z".to_owned(),
        session: sid.clone(),
        branch: DEFAULT_BRANCH.to_owned(),
        actor: "dev".to_owned(),
        model_id: None,
        machine_id: Some("desktop".to_owned()),
        attestation: None,
        prev_hash: tip.hash.clone(),
        hash: String::new(),
        detail: EventDetail::Intent {
            goal: "x".repeat(70_000),
            cleared: false,
        },
    };
    huge_ev.hash = Blake3Hasher.compute_event_hash(&huge_ev).unwrap();
    huge_ev.attestation = signer.sign_event(&huge_ev).unwrap();
    sess.branches
        .get_mut(DEFAULT_BRANCH)
        .unwrap()
        .events
        .push(huge_ev);

    sess.branches.insert(
        "extra-branch".to_owned(),
        SyncBranchSnapshot {
            meta: BranchMeta {
                session_id: sid.clone(),
                parent_session: None,
                branch: "extra-branch".to_owned(),
                parent_branch: Some(DEFAULT_BRANCH.to_owned()),
                fork_seq: Some(tip.seq),
                anchor_hash: tip.hash,
                relocated_from_branch: None,
                relocated_through_seq: None,
            },
            events: Vec::new(),
        },
    );

    let (_hdr, wire) = seal_sync_bundle(
        &payload,
        &master_key,
        &signer,
        "01ARZ3NDEKTSV4RRFFQ69G5BND".to_owned(),
        "2026-12-09T10:00:00Z".to_owned(),
    )
    .unwrap();
    let bad_bundle = root.path().join("huge_ff.arlogsync");
    fs::write(&bad_bundle, &wire).unwrap();

    // Both --dry-run and real import must reject with PayloadLimitExceeded and ZERO mutations.
    let dry = run_arlog(
        &ws_b,
        &ks_b,
        &[
            "sync",
            "import",
            "--in",
            bad_bundle.to_str().unwrap(),
            "--dry-run",
        ],
    );
    assert!(!dry.status.success());

    let real = run_arlog(
        &ws_b,
        &ks_b,
        &["sync", "import", "--in", bad_bundle.to_str().unwrap()],
    );
    assert!(!real.status.success());

    let store_b = FileStore::new(&ws_b, Blake3Hasher, SystemClock::new());
    assert_eq!(store_b.load_state(DEFAULT_BRANCH).unwrap().last_seq, 2);
    assert_eq!(
        store_b.list_branches().unwrap(),
        vec![DEFAULT_BRANCH.to_owned()]
    );
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["verify"]),
        "B untouched and valid",
    );
}

#[test]
fn redteam_high4_unsigned_legacy_event_smuggling_after_signed_fails_closed() {
    let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();

    let store_a = FileStore::new(&ws_a, Blake3Hasher, SystemClock::new());
    let mut payload = store_a
        .export_sync_payload_verified(&Ed25519SignatureVerifier)
        .unwrap();
    let sid = payload.head.session_id.clone();

    let ks = FileKeystore::open_for_workspace(ks_a.clone(), &ws_a).unwrap();
    let signer = ks.load_device_signer().unwrap();
    let master_key = ks.load_workspace_key(&payload.workspace_id, None).unwrap();

    // Append an UNSIGNED HumanDecision at seq 3 after signed seq 1..2!
    let sess = payload.sessions.get_mut(&sid).unwrap();
    let tip = sess.branches[DEFAULT_BRANCH].events.last().unwrap().clone();
    let mut smuggled = Event {
        schema_version: SCHEMA_VERSION_V1,
        id: "01ARZ3NDEKTSV4RRFFQ69G5SMG".to_owned(),
        seq: tip.seq + 1,
        ts: "2026-12-09T10:00:00Z".to_owned(),
        session: sid.clone(),
        branch: DEFAULT_BRANCH.to_owned(),
        actor: "dev".to_owned(),
        model_id: None,
        machine_id: None,
        attestation: None,
        prev_hash: tip.hash,
        hash: String::new(),
        detail: EventDetail::HumanDecision {
            request_id: Some("gate-1".to_owned()),
            task: Some("t1".to_owned()),
            decision: "APPROVED".to_owned(),
            rationale: "smuggled unsigned decision".to_owned(),
            authority_tier: AuthorityTier::HumanCli,
            session_id: sid,
            supersedes_seq: None,
            is_proof_waiver: false,
            waiver_kind: None,
        },
    };
    smuggled.hash = Blake3Hasher.compute_event_hash(&smuggled).unwrap();
    sess.branches
        .get_mut(DEFAULT_BRANCH)
        .unwrap()
        .events
        .push(smuggled);

    let (_hdr, wire) = seal_sync_bundle(
        &payload,
        &master_key,
        &signer,
        "01ARZ3NDEKTSV4RRFFQ69G5SM2".to_owned(),
        "2026-12-09T10:00:00Z".to_owned(),
    )
    .unwrap();
    let smuggle_bundle = root.path().join("smuggle.arlogsync");
    fs::write(&smuggle_bundle, &wire).unwrap();

    let out = run_arlog(
        &ws_b,
        &ks_b,
        &["sync", "import", "--in", smuggle_bundle.to_str().unwrap()],
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "unsigned event after signed chain must fail with EXIT_INTEGRITY: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let store_b = FileStore::new(&ws_b, Blake3Hasher, SystemClock::new());
    assert_eq!(store_b.load_state(DEFAULT_BRANCH).unwrap().last_seq, 2);
}

#[test]
fn redteam_medium1_head_no_rewind_on_empty_rollover_and_parent_session_cycles() {
    // 1. Self-parent_session rejected by BranchMeta::validate.
    let self_parent = BranchMeta {
        session_id: "2026-12-09-001".to_owned(),
        parent_session: Some("2026-12-09-001".to_owned()),
        branch: DEFAULT_BRANCH.to_owned(),
        parent_branch: None,
        fork_seq: None,
        anchor_hash: GENESIS_HASH.to_owned(),
        relocated_from_branch: None,
        relocated_through_seq: None,
    };
    assert!(self_parent.validate().is_err());

    // 2. Empty rolled-over session (`arlog session new` without `--carry-open`) must NOT
    //    rewind HEAD when importing an older bundle pointing at the prior session.
    let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();
    let old_bundle = root.path().join("old_b.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["sync", "export", "--out", old_bundle.to_str().unwrap()],
        ),
        "export old session from B",
    );

    // Roll over A to an empty new session `S2` (no --carry-open).
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &["session", "new"]),
        "rollover A empty",
    );
    let store_a = FileStore::new(&ws_a, Blake3Hasher, SystemClock::new());
    let (s2, _) = store_a.active_session_and_branch().unwrap();

    // Import B's older bundle onto A: HEAD must remain at `s2`!
    let out = assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &[
                "sync",
                "import",
                "--in",
                old_bundle.to_str().unwrap(),
                "--json",
            ],
        ),
        "import older bundle onto empty rollover",
    );
    let rep: Value = serde_json::from_str(&out).unwrap();
    assert!(rep["new_head"].is_null());
    let (after_sid, _) = store_a.active_session_and_branch().unwrap();
    assert_eq!(after_sid, s2);
}

#[test]
fn redteam_medium2_and_medium3_reparented_state_parity_and_session_union_cap() {
    // 1. Reparented child branch `state.json` must reflect the new `parent_branch`.
    let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "A3"]), "A3");
    assert_ok(&run_arlog(&ws_b, &ks_b, &["goal", "B3"]), "B3");
    assert_ok(
        &run_arlog(&ws_b, &ks_b, &["fork", "--at", "3", "--name", "feat-local"]),
        "fork feat-local",
    );
    let bundle_a = root.path().join("a3.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", bundle_a.to_str().unwrap()],
        ),
        "export A",
    );
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["sync", "import", "--in", bundle_a.to_str().unwrap()],
        ),
        "import A on B",
    );
    let feat_status = assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &["--branch", "feat-local", "status", "--json"],
        ),
        "feat status json",
    );
    let feat_state: SessionState = serde_json::from_str(&feat_status).unwrap();
    assert_eq!(
        feat_state.parent_branch.as_deref(),
        Some("main--div-laptop-3"),
        "reparented child state.json must match updated meta.json parent_branch"
    );

    // 2. Cumulative session union > MAX_SYNC_SESSIONS (1024) fails closed with SyncConflict.
    let signer = Ed25519EventSigner::from_seed("desktop".to_owned(), Zeroizing::new([9u8; 32]))
        .expect("signer");
    let ws_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned();
    let mut reg = MachineRegistry::new(ws_id.clone());
    reg.enroll(MachineRecord {
        machine_id: "desktop".to_owned(),
        key_id: signer.key_id().to_owned(),
        public_key: signer.public_key_b64(),
        label: None,
        enrolled_at: "2026-12-09T00:00:00Z".to_owned(),
        revoked_at: None,
        revoke_reason: None,
    })
    .unwrap();

    let mut local_sessions = BTreeMap::new();
    for i in 0..600usize {
        let sid = format!("2026-01-01-{i:04}");
        let mut bmap = BTreeMap::new();
        bmap.insert(
            DEFAULT_BRANCH.to_owned(),
            LocalBranchState {
                meta: BranchMeta {
                    session_id: sid.clone(),
                    parent_session: None,
                    branch: DEFAULT_BRANCH.to_owned(),
                    parent_branch: None,
                    fork_seq: None,
                    anchor_hash: GENESIS_HASH.to_owned(),
                    relocated_from_branch: None,
                    relocated_through_seq: None,
                },
                events: Vec::new(),
                halted: false,
                halt_reason: None,
            },
        );
        local_sessions.insert(sid, bmap);
    }
    let mut remote_sessions = BTreeMap::new();
    let extra = (MAX_SYNC_SESSIONS - 600) + 1;
    for i in 0..extra {
        let sid = format!("2026-02-01-{i:04}");
        let mut bmap = BTreeMap::new();
        bmap.insert(
            DEFAULT_BRANCH.to_owned(),
            SyncBranchSnapshot {
                meta: BranchMeta {
                    session_id: sid.clone(),
                    parent_session: None,
                    branch: DEFAULT_BRANCH.to_owned(),
                    parent_branch: None,
                    fork_seq: None,
                    anchor_hash: GENESIS_HASH.to_owned(),
                    relocated_from_branch: None,
                    relocated_through_seq: None,
                },
                events: Vec::new(),
            },
        );
        remote_sessions.insert(
            sid.clone(),
            SyncSessionSnapshot {
                session_id: sid,
                branches: bmap,
            },
        );
    }
    let local = LocalWorkspaceSnapshot {
        head: SyncHeadPointer {
            session_id: "2026-01-01-0000".to_owned(),
            default_branch: DEFAULT_BRANCH.to_owned(),
        },
        machines: Some(reg.clone()),
        sessions: local_sessions,
    };
    let incoming = SyncBundlePayload {
        schema_version: SCHEMA_VERSION_V1,
        workspace_id: ws_id,
        head: SyncHeadPointer {
            session_id: "2026-02-01-0000".to_owned(),
            default_branch: DEFAULT_BRANCH.to_owned(),
        },
        machines: reg,
        sessions: remote_sessions,
    };
    let err = plan_sync_import(
        &local,
        &incoming,
        "desktop",
        Some("laptop"),
        &Blake3Hasher,
        &Ed25519SignatureVerifier,
    )
    .expect_err("union > 1024 sessions must fail closed");
    assert!(matches!(err, ArlogError::SyncConflict { .. }));
}

#[test]
fn redteam_medium4_keystore_error_propagation_and_pre_kdf_sig_check() {
    let (root, ws_a, ks_a, ws_b, ks_b) = setup_two_synced_machines();
    assert_ok(&run_arlog(&ws_a, &ks_a, &["goal", "A3"]), "A3");
    let bundle_a = root.path().join("a3.arlogsync");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &["sync", "export", "--out", bundle_a.to_str().unwrap()],
        ),
        "export A3",
    );

    // 1. Tampered signature on an enrolled workspace must fail with EXIT_INTEGRITY (3)
    //    even when workspace key is passphrase-protected and no passphrase is supplied!
    let mut bad_sig = fs::read(&bundle_a).unwrap();
    let parsed = parse_sync_bundle_envelope(&bad_sig).unwrap();
    let sig_offset = parsed.aad.len();
    bad_sig[sig_offset] ^= 0xFF;
    let bad_sig_path = root.path().join("bad_sig.arlogsync");
    fs::write(&bad_sig_path, &bad_sig).unwrap();

    // Lock B's workspace key with a passphrase.
    let token = export_recovery(&ws_b, &ks_b);
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_b,
            &[
                "key",
                "import-recovery",
                "--token",
                &token,
                "--lock-passphrase",
                "secret-pass",
            ],
        ),
        "lock B workspace key",
    );
    // Import tampered bundle WITHOUT passphrase -> must fail with EXIT_INTEGRITY (3) from
    // pre-KDF signature check rather than EXIT_ERROR (1) missing passphrase!
    let out = run_arlog(
        &ws_b,
        &ks_b,
        &["sync", "import", "--in", bad_sig_path.to_str().unwrap()],
    );
    assert_eq!(out.status.code(), Some(3));

    // 2. On Unix, insecure 0644 permissions on device.json must fail closed instead of
    //    silently degrading local_machine_id to None!
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dev_path = ks_b.join("device.json");
        fs::set_permissions(&dev_path, fs::Permissions::from_mode(0o644)).unwrap();
        let out = run_arlog(
            &ws_b,
            &ks_b,
            &[
                "sync",
                "import",
                "--in",
                bundle_a.to_str().unwrap(),
                "--passphrase",
                "secret-pass",
            ],
        );
        assert!(
            !out.status.success(),
            "insecure device.json permissions must fail closed during sync import"
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("keystore security violation"),
            "expected KeystoreSecurityViolation, got: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
