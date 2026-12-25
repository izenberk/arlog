#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use arlog::adapters::inbound::cli::skill::{EMBEDDED_ARLOG_CLI_REF, EMBEDDED_ARLOG_OPS_SKILL};
use arlog::adapters::inbound::cli::workspace::WorkspaceRuntime;
use arlog::adapters::outbound::policy_seal::{
    compute_workspace_policy_key, verify_workspace_policy_seal_with_dirs,
};
use arlog::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use arlog::core::domain::{AllowlistRule, Config, PolicySealStatus, ProofEnvMode, ProofEnvPolicy};
use arlog::error::ArlogError;
use tempfile::TempDir;

fn arlog_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arlog")
}

fn new_secure_dir() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 tempdir");
    }
    dir
}

fn run_arlog_env(
    ws: &Path,
    envs: &[(&str, &str)],
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> std::process::Output {
    let mut cmd = Command::new(arlog_bin());
    cmd.env_remove("ARLOG_PASSPHRASE")
        .env_remove("ARLOG_WRAP_PASSPHRASE")
        .env_remove("ARLOG_LOCK_PASSPHRASE")
        .env_remove("ARLOG_POLICY_DIR")
        .env_remove("ARLOG_KEYSTORE_DIR");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.arg("--workspace").arg(ws).args(args);
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn arlog");
    if let Some(bytes) = stdin_bytes {
        child
            .stdin
            .as_mut()
            .expect("piped stdin")
            .write_all(bytes)
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait arlog")
}

fn write_secret_file(dir: &Path, name: &str, bytes: &[u8], unix_mode: u32) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, bytes).expect("write secret file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(unix_mode))
            .expect("chmod secret file");
    }
    #[cfg(not(unix))]
    let _ = unix_mode;
    path
}

/// O1: Policy seal symlink rejection and Unix 0600 file / non-0o022 parent directory checks.
#[test]
fn o1_policy_seal_symlink_and_unix_permission_hardening() {
    let ws = new_secure_dir();
    let policy_dir = new_secure_dir();
    let policy_dir_str = policy_dir.path().to_string_lossy().into_owned();

    let init = run_arlog_env(
        ws.path(),
        &[("ARLOG_POLICY_DIR", &policy_dir_str)],
        &["init", "--no-mcp-json"],
        None,
    );
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let raw_cfg = fs::read(ws.path().join(".arlog/config.json")).expect("read config");
    let (_, key) = compute_workspace_policy_key(ws.path()).expect("policy key");
    let seal_path = policy_dir.path().join(format!("{key}.json"));
    assert!(seal_path.is_file());

    let ok_info =
        verify_workspace_policy_seal_with_dirs(ws.path(), &raw_cfg, policy_dir.path(), None);
    assert!(matches!(ok_info.status, PolicySealStatus::Sealed { .. }));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        // 1. Permissive seal file (0644) -> InvalidSeal & CLI `policy status` exits 3
        fs::set_permissions(&seal_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let bad_file =
            verify_workspace_policy_seal_with_dirs(ws.path(), &raw_cfg, policy_dir.path(), None);
        assert!(
            matches!(bad_file.status, PolicySealStatus::InvalidSeal { ref reason } if reason.contains("0644") || reason.contains("0600")),
            "expected InvalidSeal for 0644 seal file, got {:?}",
            bad_file.status
        );
        let status_bad = run_arlog_env(
            ws.path(),
            &[("ARLOG_POLICY_DIR", &policy_dir_str)],
            &["policy", "status"],
            None,
        );
        assert_eq!(status_bad.status.code(), Some(3));

        // Restore 0600 -> Sealed
        fs::set_permissions(&seal_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        let restored =
            verify_workspace_policy_seal_with_dirs(ws.path(), &raw_cfg, policy_dir.path(), None);
        assert!(matches!(restored.status, PolicySealStatus::Sealed { .. }));

        // 2. Group/world-writable parent directory (0775 / 0777) -> InvalidSeal, 0755 -> Sealed
        for bad_mode in [0o775, 0o777] {
            fs::set_permissions(policy_dir.path(), fs::Permissions::from_mode(bad_mode))
                .expect("chmod bad parent");
            let bad_dir = verify_workspace_policy_seal_with_dirs(
                ws.path(),
                &raw_cfg,
                policy_dir.path(),
                None,
            );
            assert!(
                matches!(bad_dir.status, PolicySealStatus::InvalidSeal { ref reason } if reason.contains("writable")),
                "expected InvalidSeal for parent mode {:04o}, got {:?}",
                bad_mode,
                bad_dir.status
            );
            // Writing a seal into a group/world-writable parent dir also fails closed
            let seal_write = run_arlog_env(
                ws.path(),
                &[("ARLOG_POLICY_DIR", &policy_dir_str)],
                &["policy", "seal"],
                None,
            );
            assert_eq!(seal_write.status.code(), Some(3));
        }

        // 0755 parent directory + 0600 seal file -> Sealed
        fs::set_permissions(policy_dir.path(), fs::Permissions::from_mode(0o755))
            .expect("chmod 0755");
        let ok_0755 =
            verify_workspace_policy_seal_with_dirs(ws.path(), &raw_cfg, policy_dir.path(), None);
        assert!(
            matches!(ok_0755.status, PolicySealStatus::Sealed { .. }),
            "expected Sealed for 0755 parent + 0600 file, got {:?}",
            ok_0755.status
        );
        fs::set_permissions(policy_dir.path(), fs::Permissions::from_mode(0o700))
            .expect("chmod 0700");

        // 3. Symlink seal file -> InvalidSeal
        let target_copy = policy_dir.path().join("real_target.json");
        fs::copy(&seal_path, &target_copy).expect("copy seal");
        fs::set_permissions(&target_copy, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
        fs::remove_file(&seal_path).expect("rm seal");
        symlink(&target_copy, &seal_path).expect("symlink seal");
        let sym_info =
            verify_workspace_policy_seal_with_dirs(ws.path(), &raw_cfg, policy_dir.path(), None);
        assert!(
            matches!(sym_info.status, PolicySealStatus::InvalidSeal { ref reason } if reason.contains("symlink")),
            "expected InvalidSeal for symlink seal, got {:?}",
            sym_info.status
        );
    }
}

/// O2: Lock-held `allowlist` mandatory auto-seal rollback + `policy seal|status` `.arlog/lock` contention.
#[test]
fn o2_allowlist_lock_rollback_and_policy_lock_contention() {
    let ws = new_secure_dir();
    let policy_dir = new_secure_dir();
    let policy_dir_str = policy_dir.path().to_string_lossy().into_owned();

    let init = run_arlog_env(
        ws.path(),
        &[("ARLOG_POLICY_DIR", &policy_dir_str)],
        &["init", "--no-mcp-json"],
        None,
    );
    assert!(init.status.success());

    // Add one rule normally so we can test both add and remove rollback.
    let add_ok = run_arlog_env(
        ws.path(),
        &[("ARLOG_POLICY_DIR", &policy_dir_str)],
        &["allowlist", "add", "echo", "--prefix", "ok"],
        None,
    );
    assert!(
        add_ok.status.success(),
        "allowlist add failed: {}",
        String::from_utf8_lossy(&add_ok.stderr)
    );

    let cfg_path = ws.path().join(".arlog/config.json");

    // Point ARLOG_POLICY_DIR to a regular file -> mandatory auto-seal fails.
    // Note: WorkspaceRuntime checks seal validity up front against ARLOG_POLICY_DIR, so instead
    // simulate a valid seal check followed by write failure via a read-only policy_dir or pre-existing
    // seal file with unwritable directory.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let before_bytes = fs::read(&cfg_path).expect("read config before");
        // Make policy_dir read-only (0500): existing seal is readable & SEALED, but creating the
        // temp file for the new seal fails -> mandatory auto-seal fails -> config.json MUST roll back!
        fs::set_permissions(policy_dir.path(), fs::Permissions::from_mode(0o500))
            .expect("chmod 0500");

        let add_fail = run_arlog_env(
            ws.path(),
            &[("ARLOG_POLICY_DIR", &policy_dir_str)],
            &["allowlist", "add", "git", "--prefix", "status"],
            None,
        );
        assert!(
            !add_fail.status.success(),
            "allowlist add must fail when mandatory auto-seal cannot write"
        );
        let after_add_fail = fs::read(&cfg_path).expect("read config after add fail");
        assert_eq!(
            after_add_fail, before_bytes,
            "config.json must be atomically rolled back on mandatory seal failure"
        );

        let rm_fail = run_arlog_env(
            ws.path(),
            &[("ARLOG_POLICY_DIR", &policy_dir_str)],
            &["allowlist", "remove", "echo"],
            None,
        );
        assert!(
            !rm_fail.status.success(),
            "allowlist remove must fail when mandatory auto-seal cannot write"
        );
        let after_rm_fail = fs::read(&cfg_path).expect("read config after rm fail");
        assert_eq!(
            after_rm_fail, before_bytes,
            "config.json must be atomically rolled back on allowlist remove seal failure"
        );

        // Policy status MUST still report SEALED (no self-inflicted CONFIG_SEAL_MISMATCH)
        let status_after = run_arlog_env(
            ws.path(),
            &[("ARLOG_POLICY_DIR", &policy_dir_str)],
            &["policy", "status"],
            None,
        );
        assert!(
            status_after.status.success(),
            "policy status must remain SEALED after rollback: {}",
            String::from_utf8_lossy(&status_after.stdout)
        );

        fs::set_permissions(policy_dir.path(), fs::Permissions::from_mode(0o700))
            .expect("restore 0700");
    }

    // Lower lock_timeout_secs to 1 and re-seal so lock-contention test completes quickly.
    let mut cfg: Config = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg.lock_timeout_secs = 1;
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    let reseal = run_arlog_env(
        ws.path(),
        &[("ARLOG_POLICY_DIR", &policy_dir_str)],
        &["policy", "seal"],
        None,
    );
    assert!(reseal.status.success());

    // Hold exclusive .arlog/lock in-process -> both `policy seal` and `policy status` MUST block and hit LockTimeout.
    let store = FileStore::new(ws.path(), Blake3Hasher, SystemClock::new());
    let guard = store
        .acquire_workspace_lock(true)
        .expect("acquire exclusive workspace lock");

    let seal_blocked = run_arlog_env(
        ws.path(),
        &[("ARLOG_POLICY_DIR", &policy_dir_str)],
        &["policy", "seal"],
        None,
    );
    assert_eq!(
        seal_blocked.status.code(),
        Some(1),
        "policy seal must honor .arlog/lock: stderr={}",
        String::from_utf8_lossy(&seal_blocked.stderr)
    );
    assert!(
        String::from_utf8_lossy(&seal_blocked.stderr)
            .to_lowercase()
            .contains("lock"),
        "expected lock timeout error, got: {}",
        String::from_utf8_lossy(&seal_blocked.stderr)
    );

    let status_blocked = run_arlog_env(
        ws.path(),
        &[("ARLOG_POLICY_DIR", &policy_dir_str)],
        &["policy", "status"],
        None,
    );
    assert_eq!(
        status_blocked.status.code(),
        Some(1),
        "policy status must honor .arlog/lock: stderr={}",
        String::from_utf8_lossy(&status_blocked.stderr)
    );

    drop(guard);

    // Once released, both succeed cleanly.
    let status_ok = run_arlog_env(
        ws.path(),
        &[("ARLOG_POLICY_DIR", &policy_dir_str)],
        &["policy", "status"],
        None,
    );
    assert!(status_ok.status.success());
}

/// O3: Secret-free env/file/stdin passphrase inputs across primary, wrap, and lock roles.
#[test]
fn o3_secret_free_passphrase_inputs_across_roles() {
    let ws_a = new_secure_dir();
    let ws_b = new_secure_dir();
    let ks_a_root = new_secure_dir();
    let ks_b_root = new_secure_dir();
    let policy_dir = new_secure_dir();
    let secrets_dir = new_secure_dir();

    let ks_a = ks_a_root.path().join("ks");
    let ks_b = ks_b_root.path().join("ks");
    let ks_a_str = ks_a.to_string_lossy().into_owned();
    let ks_b_str = ks_b.to_string_lossy().into_owned();
    let pol_str = policy_dir.path().to_string_lossy().into_owned();

    // Init ws_a and ws_b
    for ws in [ws_a.path(), ws_b.path()] {
        let out = run_arlog_env(
            ws,
            &[("ARLOG_POLICY_DIR", &pol_str)],
            &["init", "--no-mcp-json"],
            None,
        );
        assert!(out.status.success());
    }

    // 1. `machine init --passphrase-file` (0600, trailing \n)
    let ws_pass_file =
        write_secret_file(secrets_dir.path(), "ws_pass.txt", b"ws-secret-1\n", 0o600);
    let ws_pass_file_str = ws_pass_file.to_string_lossy().into_owned();
    let m_init = run_arlog_env(
        ws_a.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_a_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &[
            "machine",
            "init",
            "--id",
            "dev-a",
            "--passphrase-file",
            &ws_pass_file_str,
        ],
        None,
    );
    assert!(
        m_init.status.success(),
        "machine init --passphrase-file failed: {}",
        String::from_utf8_lossy(&m_init.stderr)
    );

    // 2. `key export-recovery` with ARLOG_WRAP_PASSPHRASE + --passphrase-stdin (trailing \r\n)
    let exp_env = run_arlog_env(
        ws_a.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_a_str),
            ("ARLOG_POLICY_DIR", &pol_str),
            ("ARLOG_WRAP_PASSPHRASE", "wrap-env-pw"),
        ],
        &["key", "export-recovery", "--passphrase-stdin"],
        Some(b"ws-secret-1\r\n"),
    );
    assert!(
        exp_env.status.success(),
        "export-recovery env wrap failed: {}",
        String::from_utf8_lossy(&exp_env.stderr)
    );
    let rec_tok_env = String::from_utf8(exp_env.stdout).unwrap().trim().to_owned();
    assert!(rec_tok_env.starts_with("arlog-rec-v2p:"));

    // 3. `key export-recovery` with --wrap-passphrase-file (0400, trailing \r\n)
    let wrap_file = write_secret_file(secrets_dir.path(), "wrap.txt", b"wrap-file-pw\r\n", 0o400);
    let wrap_file_str = wrap_file.to_string_lossy().into_owned();
    let exp_file = run_arlog_env(
        ws_a.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_a_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &[
            "key",
            "export-recovery",
            "--passphrase-file",
            &ws_pass_file_str,
            "--wrap-passphrase-file",
            &wrap_file_str,
        ],
        None,
    );
    assert!(
        exp_file.status.success(),
        "export-recovery file wrap failed: {}",
        String::from_utf8_lossy(&exp_file.stderr)
    );
    let rec_tok_file = String::from_utf8(exp_file.stdout)
        .unwrap()
        .trim()
        .to_owned();
    assert!(rec_tok_file.starts_with("arlog-rec-v2p:"));

    // 4. `key export-recovery` with --wrap-passphrase-stdin
    let exp_stdin = run_arlog_env(
        ws_a.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_a_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &[
            "key",
            "export-recovery",
            "--passphrase-file",
            &ws_pass_file_str,
            "--wrap-passphrase-stdin",
        ],
        Some(b"wrap-stdin-pw\n"),
    );
    assert!(
        exp_stdin.status.success(),
        "export-recovery stdin wrap failed: {}",
        String::from_utf8_lossy(&exp_stdin.stderr)
    );
    let rec_tok_stdin = String::from_utf8(exp_stdin.stdout)
        .unwrap()
        .trim()
        .to_owned();
    assert!(rec_tok_stdin.starts_with("arlog-rec-v2p:"));

    // 5. `key import-recovery` with --passphrase-file + --lock-passphrase-stdin
    let imp_b = run_arlog_env(
        ws_b.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_b_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &[
            "key",
            "import-recovery",
            "--token",
            &rec_tok_file,
            "--passphrase-file",
            &wrap_file_str,
            "--lock-passphrase-stdin",
        ],
        Some(b"locked-on-b\n"),
    );
    assert!(
        imp_b.status.success(),
        "import-recovery lock-stdin failed: {}",
        String::from_utf8_lossy(&imp_b.stderr)
    );

    // 6. Verify ws_b key works via `sync export` on ws_a using `--passphrase-stdin` and `sync import --dry-run` on ws_b using `--passphrase-file`
    let bundle_path = secrets_dir.path().join("bundle.arlog");
    let bundle_str = bundle_path.to_string_lossy().into_owned();
    let sync_exp = run_arlog_env(
        ws_a.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_a_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &["sync", "export", "--out", &bundle_str, "--passphrase-stdin"],
        Some(b"ws-secret-1\n"),
    );
    assert!(
        sync_exp.status.success(),
        "sync export --passphrase-stdin failed: {}",
        String::from_utf8_lossy(&sync_exp.stderr)
    );

    let b_lock_file = write_secret_file(secrets_dir.path(), "b_lock.txt", b"locked-on-b\n", 0o600);
    let b_lock_file_str = b_lock_file.to_string_lossy().into_owned();
    let sync_imp = run_arlog_env(
        ws_b.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_b_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &[
            "sync",
            "import",
            "--in",
            &bundle_str,
            "--dry-run",
            "--passphrase-file",
            &b_lock_file_str,
        ],
        None,
    );
    assert!(
        sync_imp.status.success(),
        "sync import --passphrase-file failed: {}",
        String::from_utf8_lossy(&sync_imp.stderr)
    );

    // 7. Root key parity: `key init-root --passphrase-stdin` -> `key export-root --wrap-passphrase-stdin` -> `key import-root` via ARLOG_LOCK_PASSPHRASE
    let root_init = run_arlog_env(
        ws_a.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_a_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &["key", "init-root", "--passphrase-stdin"],
        Some(b"root-pw-a\n"),
    );
    assert!(
        root_init.status.success(),
        "key init-root --passphrase-stdin failed: {}",
        String::from_utf8_lossy(&root_init.stderr)
    );

    let root_pw_file = write_secret_file(secrets_dir.path(), "root_a.txt", b"root-pw-a\n", 0o600);
    let root_pw_file_str = root_pw_file.to_string_lossy().into_owned();
    let root_exp = run_arlog_env(
        ws_a.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_a_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &[
            "key",
            "export-root",
            "--passphrase-file",
            &root_pw_file_str,
            "--wrap-passphrase-stdin",
        ],
        Some(b"root-wrap-pw\r\n"),
    );
    assert!(
        root_exp.status.success(),
        "key export-root --wrap-passphrase-stdin failed: {}",
        String::from_utf8_lossy(&root_exp.stderr)
    );
    let root_tok = String::from_utf8(root_exp.stdout)
        .unwrap()
        .trim()
        .to_owned();
    assert!(root_tok.starts_with("arlog-root-v2p:"));

    let root_imp = run_arlog_env(
        ws_b.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_b_str),
            ("ARLOG_POLICY_DIR", &pol_str),
            ("ARLOG_LOCK_PASSPHRASE", "root-lock-env"),
        ],
        &[
            "key",
            "import-root",
            "--token",
            &root_tok,
            "--passphrase-stdin",
        ],
        Some(b"root-wrap-pw\n"),
    );
    assert!(
        root_imp.status.success(),
        "key import-root ARLOG_LOCK_PASSPHRASE failed: {}",
        String::from_utf8_lossy(&root_imp.stderr)
    );

    // Verify imported root key unlocks only with `root-lock-env`
    let root_re_exp = run_arlog_env(
        ws_b.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_b_str),
            ("ARLOG_POLICY_DIR", &pol_str),
            ("ARLOG_PASSPHRASE", "root-lock-env"),
        ],
        &["key", "export-root"],
        None,
    );
    // ws_b has no .arlog/machines.json yet, so import the recovery token / check keystore directly via import with --lock-passphrase-file on ws_a instead:
    assert!(!root_re_exp.status.success()); // MachineNotInitialized on ws_b (expected)

    let root_imp_file = run_arlog_env(
        ws_a.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_a_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &[
            "key",
            "import-root",
            "--token",
            &root_tok,
            "--passphrase-stdin",
            "--lock-passphrase-file",
            &b_lock_file_str,
        ],
        Some(b"root-wrap-pw\n"),
    );
    assert!(
        root_imp_file.status.success(),
        "key import-root --lock-passphrase-file failed: {}",
        String::from_utf8_lossy(&root_imp_file.stderr)
    );
    let verify_relocked = run_arlog_env(
        ws_a.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_a_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &["key", "export-root", "--passphrase-file", &b_lock_file_str],
        None,
    );
    assert!(
        verify_relocked.status.success(),
        "export-root after lock-passphrase-file failed: {}",
        String::from_utf8_lossy(&verify_relocked.stderr)
    );
    assert!(
        String::from_utf8(verify_relocked.stdout)
            .unwrap()
            .trim()
            .starts_with("arlog-root-v2:")
    );

    // Unused variable silence: verify rec_tok_env and rec_tok_stdin unwrap cleanly too
    let imp_env_tok = run_arlog_env(
        ws_b.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_b_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &[
            "key",
            "import-recovery",
            "--token",
            &rec_tok_env,
            "--passphrase-stdin",
            "--lock-passphrase-file",
            &b_lock_file_str,
        ],
        Some(b"wrap-env-pw\n"),
    );
    assert!(imp_env_tok.status.success());

    let imp_stdin_tok = run_arlog_env(
        ws_b.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_b_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &[
            "key",
            "import-recovery",
            "--token",
            &rec_tok_stdin,
            "--passphrase-stdin",
        ],
        Some(b"wrap-stdin-pw\n"),
    );
    assert!(imp_stdin_tok.status.success());
}

/// O4: Passphrase file/stdin rejection (permissions, symlink, size, empty, UTF-8) & flag conflicts.
#[test]
fn o4_passphrase_rejection_and_conflict_oracles() {
    let ws = new_secure_dir();
    let ks_root = new_secure_dir();
    let policy_dir = new_secure_dir();
    let secrets_dir = new_secure_dir();

    let ks = ks_root.path().join("ks");
    let ks_str = ks.to_string_lossy().into_owned();
    let pol_str = policy_dir.path().to_string_lossy().into_owned();

    assert!(
        run_arlog_env(
            ws.path(),
            &[("ARLOG_POLICY_DIR", &pol_str)],
            &["init", "--no-mcp-json"],
            None,
        )
        .status
        .success()
    );
    assert!(
        run_arlog_env(
            ws.path(),
            &[
                ("ARLOG_KEYSTORE_DIR", &ks_str),
                ("ARLOG_POLICY_DIR", &pol_str)
            ],
            &["machine", "init", "--id", "dev-err"],
            None,
        )
        .status
        .success()
    );

    // 1. Conflicting flags -> exit 2
    let dummy_file = write_secret_file(secrets_dir.path(), "ok.txt", b"secret\n", 0o600);
    let dummy_str = dummy_file.to_string_lossy().into_owned();
    for bad_args in [
        vec![
            "key",
            "export-recovery",
            "--wrap-passphrase",
            "a",
            "--wrap-passphrase-file",
            &dummy_str,
        ],
        vec![
            "key",
            "export-recovery",
            "--passphrase-stdin",
            "--wrap-passphrase-stdin",
        ],
        vec![
            "key",
            "import-recovery",
            "--token",
            "x",
            "--passphrase-stdin",
            "--lock-passphrase-stdin",
        ],
        vec![
            "key",
            "import-recovery",
            "--token",
            "x",
            "--lock-passphrase",
            "a",
            "--lock-passphrase-stdin",
        ],
        vec!["machine", "init", "--passphrase", "a", "--passphrase-stdin"],
    ] {
        let out = run_arlog_env(
            ws.path(),
            &[
                ("ARLOG_KEYSTORE_DIR", &ks_str),
                ("ARLOG_POLICY_DIR", &pol_str),
            ],
            &bad_args,
            Some(b"secret\n"),
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for conflicting args {:?}, got {:?}",
            bad_args,
            out.status.code()
        );
    }

    // 2. Oversized (> 4096 B), empty, newline-only, and non-UTF-8 stdin -> exit 2
    let too_big = vec![b'a'; 4_097];
    for bad_stdin in [
        too_big.as_slice(),
        b"".as_slice(),
        b"\n".as_slice(),
        b"\r\n".as_slice(),
        b"\n\n".as_slice(),
        &[0xff, 0xfe, 0xfd],
    ] {
        let out = run_arlog_env(
            ws.path(),
            &[
                ("ARLOG_KEYSTORE_DIR", &ks_str),
                ("ARLOG_POLICY_DIR", &pol_str),
            ],
            &["key", "export-recovery", "--wrap-passphrase-stdin"],
            Some(bad_stdin),
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for bad stdin (len={}), stderr={}",
            bad_stdin.len(),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 3. Oversized (> 4096 B), empty, newline-only, non-UTF-8 files -> exit 2
    let f_big = write_secret_file(secrets_dir.path(), "big.txt", &too_big, 0o600);
    let f_empty = write_secret_file(secrets_dir.path(), "empty.txt", b"", 0o600);
    let f_crlf = write_secret_file(secrets_dir.path(), "crlf.txt", b"\r\n", 0o600);
    let f_utf8 = write_secret_file(secrets_dir.path(), "badutf8.txt", &[0xff, 0xfe], 0o600);
    for bad_path in [&f_big, &f_empty, &f_crlf, &f_utf8] {
        let p = bad_path.to_string_lossy().into_owned();
        let out = run_arlog_env(
            ws.path(),
            &[
                ("ARLOG_KEYSTORE_DIR", &ks_str),
                ("ARLOG_POLICY_DIR", &pol_str),
            ],
            &["key", "export-recovery", "--wrap-passphrase-file", &p],
            None,
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for bad file {}, stderr={}",
            p,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. Unix 0644 file and symlink file -> exit 2
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let f_0644 = write_secret_file(secrets_dir.path(), "world.txt", b"pw\n", 0o644);
        let p_0644 = f_0644.to_string_lossy().into_owned();
        let out_0644 = run_arlog_env(
            ws.path(),
            &[
                ("ARLOG_KEYSTORE_DIR", &ks_str),
                ("ARLOG_POLICY_DIR", &pol_str),
            ],
            &["key", "export-recovery", "--wrap-passphrase-file", &p_0644],
            None,
        );
        assert_eq!(
            out_0644.status.code(),
            Some(2),
            "expected exit 2 for 0644 passphrase file, stderr={}",
            String::from_utf8_lossy(&out_0644.stderr)
        );

        let sym_path = secrets_dir.path().join("sym.txt");
        symlink(&dummy_file, &sym_path).expect("symlink secret");
        let p_sym = sym_path.to_string_lossy().into_owned();
        let out_sym = run_arlog_env(
            ws.path(),
            &[
                ("ARLOG_KEYSTORE_DIR", &ks_str),
                ("ARLOG_POLICY_DIR", &pol_str),
            ],
            &["key", "export-recovery", "--wrap-passphrase-file", &p_sym],
            None,
        );
        assert_eq!(
            out_sym.status.code(),
            Some(2),
            "expected exit 2 for symlink passphrase file, stderr={}",
            String::from_utf8_lossy(&out_sym.stderr)
        );
    }

    // 5. Empty ARLOG_WRAP_PASSPHRASE="" is treated as unset (unwrapped arlog-rec-v2: token)
    let out_empty_env = run_arlog_env(
        ws.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_str),
            ("ARLOG_POLICY_DIR", &pol_str),
            ("ARLOG_WRAP_PASSPHRASE", ""),
        ],
        &["key", "export-recovery"],
        None,
    );
    assert!(
        out_empty_env.status.success(),
        "empty wrap env should fall back to unwrapped: {}",
        String::from_utf8_lossy(&out_empty_env.stderr)
    );
    assert!(
        String::from_utf8(out_empty_env.stdout)
            .unwrap()
            .trim()
            .starts_with("arlog-rec-v2:")
    );
}

/// O5: Multi-OS CI workflow, release `--locked`, packaging metadata, LICENSE, pruned Slice 37 docs, and embedded caps.
#[test]
fn o5_ci_packaging_docs_and_embedded_caps() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));

    let ci_yml = fs::read_to_string(root.join(".github/workflows/ci.yml")).expect("read ci.yml");
    for needle in [
        "pull_request:",
        "ubuntu-24.04",
        "windows-latest",
        "macos-15",
        "fail-fast: false",
        "1.88.0",
        "cargo fmt --all -- --check",
        "cargo check --all-targets --locked",
        "cargo clippy --all-targets --all-features -- -D warnings",
        "cargo test --all-targets --locked",
    ] {
        assert!(ci_yml.contains(needle), "ci.yml missing `{needle}`");
    }

    let release_yml =
        fs::read_to_string(root.join(".github/workflows/release.yml")).expect("read release.yml");
    assert!(release_yml.contains("cargo test --all-targets --locked"));

    let cargo_toml = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    let expected_version = format!("version = \"{}\"", env!("CARGO_PKG_VERSION"));
    for needle in [
        expected_version.as_str(),
        "rust-version = \"1.88\"",
        "license = \"MIT\"",
        "repository = \"https://github.com/izenberk/arlog\"",
    ] {
        assert!(cargo_toml.contains(needle), "Cargo.toml missing `{needle}`");
    }

    let license = fs::read_to_string(root.join("LICENSE")).expect("read LICENSE");
    assert!(license.contains("MIT License"));
    assert!(license.contains("izenberk"));

    assert!(
        !root
            .join("docs/briefs/37-v2-3-2-windows-node-hardening.md")
            .exists()
    );
    assert!(
        !root
            .join("docs/specs/37-v2-3-2-windows-node-hardening.md")
            .exists()
    );

    assert!(EMBEDDED_ARLOG_OPS_SKILL.len() <= 8_192);
    assert!(EMBEDDED_ARLOG_CLI_REF.len() <= 16_384);
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("~/.config/arlog/keystore"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("%APPDATA%\\arlog\\keystore"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("skill print"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("ARLOG_WRAP_PASSPHRASE"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("ARLOG_LOCK_PASSPHRASE"));
}

/// RT-HIGH-1: `ARLOG_WRAP_PASSPHRASE` and `ARLOG_LOCK_PASSPHRASE` must be in `HARD_DENY_ENV_KEYS`
/// (rejected in `proof_env.passthrough` and stripped in both `Scrub` and `Inherit` modes).
#[test]
fn rt_high1_wrap_and_lock_passphrase_env_vars_in_hard_deny_floor() {
    for bad_key in [
        "ARLOG_WRAP_PASSPHRASE",
        "arlog_wrap_passphrase",
        "ARLOG_LOCK_PASSPHRASE",
        "Arlog_Lock_Passphrase",
    ] {
        let policy = ProofEnvPolicy {
            mode: ProofEnvMode::Scrub,
            passthrough: vec![bad_key.to_owned()],
            extra_deny: vec![],
        };
        assert!(
            policy.validate().is_err(),
            "{bad_key} must be rejected in proof_env.passthrough"
        );
    }

    let host_env = vec![
        ("PATH".to_owned(), "/usr/bin".to_owned()),
        ("ARLOG_PASSPHRASE".to_owned(), "s1".to_owned()),
        ("ARLOG_WRAP_PASSPHRASE".to_owned(), "s2".to_owned()),
        ("ARLOG_LOCK_PASSPHRASE".to_owned(), "s3".to_owned()),
        ("arlog_wrap_passphrase".to_owned(), "s4".to_owned()),
        ("arlog_lock_passphrase".to_owned(), "s5".to_owned()),
    ];

    for mode in [ProofEnvMode::Scrub, ProofEnvMode::Inherit] {
        let policy = ProofEnvPolicy {
            mode,
            passthrough: vec![],
            extra_deny: vec![],
        };
        let resolved = policy.resolve_allowed_env(host_env.clone(), false);
        for (k, _) in &resolved.pairs {
            let upper = k.to_ascii_uppercase();
            assert!(
                !matches!(
                    upper.as_str(),
                    "ARLOG_PASSPHRASE" | "ARLOG_WRAP_PASSPHRASE" | "ARLOG_LOCK_PASSPHRASE"
                ),
                "hard-denied passphrase var `{k}` leaked in mode {mode:?}"
            );
        }
    }
}

/// RT-HIGH-2: `WorkspaceRuntime::open_with_tz_override` and `reload_config_if_changed`
/// acquire shared `.arlog/lock` so concurrent writers never expose a torn `(new config, old seal)`.
#[test]
fn rt_high2_workspace_runtime_honors_shared_lock_on_open_and_reload() {
    let ws = new_secure_dir();
    let policy_dir = new_secure_dir();
    let pol_str = policy_dir.path().to_string_lossy().into_owned();

    assert!(
        run_arlog_env(
            ws.path(),
            &[("ARLOG_POLICY_DIR", &pol_str)],
            &["init", "--no-mcp-json"],
            None,
        )
        .status
        .success()
    );

    // Set lock_timeout_secs = 1 and re-seal so lock contention assertions complete quickly.
    let cfg_path = ws.path().join(".arlog/config.json");
    let mut cfg: Config = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg.lock_timeout_secs = 1;
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    assert!(
        run_arlog_env(
            ws.path(),
            &[("ARLOG_POLICY_DIR", &pol_str)],
            &["policy", "seal"],
            None,
        )
        .status
        .success()
    );

    let mut rt = WorkspaceRuntime::open_with_tz_override(ws.path().to_path_buf(), None)
        .expect("open runtime");
    let store = FileStore::new(ws.path(), Blake3Hasher, SystemClock::new());
    let guard = store
        .acquire_workspace_lock(true)
        .expect("acquire exclusive lock");

    let open_err = match WorkspaceRuntime::open_with_tz_override(ws.path().to_path_buf(), None) {
        Ok(_) => panic!(
            "open_with_tz_override must block/fail with LockTimeout while exclusive lock is held"
        ),
        Err(err) => err,
    };
    assert!(
        matches!(open_err, ArlogError::LockTimeout { .. }),
        "expected LockTimeout on open, got: {open_err:?}"
    );

    let reload_err = rt
        .reload_config_if_changed()
        .expect_err("reload_config_if_changed must honor shared .arlog/lock");
    assert!(
        matches!(reload_err, ArlogError::LockTimeout { .. }),
        "expected LockTimeout on reload, got: {reload_err:?}"
    );

    drop(guard);

    assert!(
        WorkspaceRuntime::open_with_tz_override(ws.path().to_path_buf(), None).is_ok(),
        "open succeeds once exclusive lock is released"
    );
    assert!(
        rt.reload_config_if_changed().is_ok(),
        "reload succeeds once exclusive lock is released"
    );
}

/// RT-MED-1 & RT-O1: Trailing-slash symlink on `ARLOG_POLICY_DIR`, `0640`/`0604` seal modes,
/// and oversized (`16,385 B`) seal files all fail closed as `InvalidSeal`.
#[test]
fn rt_med1_policy_seal_trailing_slash_symlink_modes_and_size_cap() {
    let ws = new_secure_dir();
    let policy_dir = new_secure_dir();
    let pol_str = policy_dir.path().to_string_lossy().into_owned();

    assert!(
        run_arlog_env(
            ws.path(),
            &[("ARLOG_POLICY_DIR", &pol_str)],
            &["init", "--no-mcp-json"],
            None,
        )
        .status
        .success()
    );
    let raw_cfg = fs::read(ws.path().join(".arlog/config.json")).expect("read config");
    let (_, key) = compute_workspace_policy_key(ws.path()).expect("policy key");
    let seal_path = policy_dir.path().join(format!("{key}.json"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        // 1. Trailing slash on symlinked policy dir must NOT bypass symlink detection.
        let sym_parent = new_secure_dir();
        let sym_dir = sym_parent.path().join("policies_link");
        symlink(policy_dir.path(), &sym_dir).expect("symlink policy dir");
        let sym_with_slash = format!("{}/", sym_dir.display());
        let sym_path_slash = PathBuf::from(&sym_with_slash);

        let info =
            verify_workspace_policy_seal_with_dirs(ws.path(), &raw_cfg, &sym_path_slash, None);
        assert!(
            matches!(info.status, PolicySealStatus::InvalidSeal { ref reason } if reason.contains("symlink")),
            "trailing-slash symlink policy dir must fail closed as InvalidSeal, got {:?}",
            info.status
        );
        let seal_cmd = run_arlog_env(
            ws.path(),
            &[("ARLOG_POLICY_DIR", &sym_with_slash)],
            &["policy", "seal"],
            None,
        );
        assert_eq!(seal_cmd.status.code(), Some(3));

        // 2. Group-only (0640) and world-only (0604) seal file modes -> InvalidSeal
        for bad_mode in [0o640, 0o604] {
            fs::set_permissions(&seal_path, fs::Permissions::from_mode(bad_mode)).unwrap();
            let bad = verify_workspace_policy_seal_with_dirs(
                ws.path(),
                &raw_cfg,
                policy_dir.path(),
                None,
            );
            assert!(
                matches!(bad.status, PolicySealStatus::InvalidSeal { .. }),
                "expected InvalidSeal for seal mode {:04o}, got {:?}",
                bad_mode,
                bad.status
            );
        }
        fs::set_permissions(&seal_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 3. Oversized seal file (16,385 B > MAX_POLICY_SEAL_FILE_BYTES) -> InvalidSeal
    let oversized = vec![b' '; 16_385];
    fs::write(&seal_path, &oversized).expect("write oversized seal");
    let big_info =
        verify_workspace_policy_seal_with_dirs(ws.path(), &raw_cfg, policy_dir.path(), None);
    assert!(
        matches!(big_info.status, PolicySealStatus::InvalidSeal { ref reason } if reason.contains("exceeds maximum size")),
        "expected InvalidSeal for oversized seal, got {:?}",
        big_info.status
    );
}

/// RT-HIGH-3 & Cross-Platform Rollback + Passphrase Boundary Matrix:
/// - Cross-platform `update_config_with_post_hook` rollback on `post_write` error.
/// - Tamper-under-lock detection refuses to launder tampered `config.json`.
/// - Exact 4096 B / 4095 B+\n / 4096 B+\n passphrase boundaries, double `\n\n` preservation,
///   `ARLOG_LOCK_PASSPHRASE=""`, CLI precedence over env, and root/revoke flag conflicts.
#[test]
fn rt_rollback_and_passphrase_boundary_matrix() {
    let ws = new_secure_dir();
    let policy_dir = new_secure_dir();
    let ks_root = new_secure_dir();
    let secrets_dir = new_secure_dir();

    let pol_str = policy_dir.path().to_string_lossy().into_owned();
    let ks_str = ks_root.path().join("ks").to_string_lossy().into_owned();

    assert!(
        run_arlog_env(
            ws.path(),
            &[("ARLOG_POLICY_DIR", &pol_str)],
            &["init", "--no-mcp-json"],
            None,
        )
        .status
        .success()
    );

    // 1. Cross-platform transactional rollback in FileStore::update_config_with_post_hook
    let cfg_path = ws.path().join(".arlog/config.json");
    let prior_bytes = fs::read(&cfg_path).expect("read config");
    let store = FileStore::new(ws.path(), Blake3Hasher, SystemClock::new());
    let hook_err = store
        .update_config_with_post_hook(
            |locked_prior, cfg| {
                assert_eq!(locked_prior, prior_bytes.as_slice());
                cfg.allowlist.push(AllowlistRule {
                    program: "cargo".to_owned(),
                    allowed_arg_prefixes: vec!["test".to_owned()],
                    timeout_secs: Some(30),
                });
                Ok(())
            },
            |_new_bytes| {
                Err::<(), ArlogError>(ArlogError::ConfigSealMismatch {
                    reason: "simulated mandatory seal failure".to_owned(),
                })
            },
        )
        .expect_err("post_write failure must propagate");
    assert!(matches!(hook_err, ArlogError::ConfigSealMismatch { .. }));
    assert_eq!(
        fs::read(&cfg_path).expect("read rolled-back config"),
        prior_bytes,
        "config.json must be restored byte-for-byte after post_write error"
    );

    // 2. Initialize machine for passphrase boundary matrix
    assert!(
        run_arlog_env(
            ws.path(),
            &[
                ("ARLOG_KEYSTORE_DIR", &ks_str),
                ("ARLOG_POLICY_DIR", &pol_str)
            ],
            &["machine", "init", "--id", "dev-bnd"],
            None,
        )
        .status
        .success()
    );

    // Exact 4,096 B raw & 4,095 B + "\n" pass; 4,096 B + "\n" (4,097 B) fails exit 2.
    let exact_4096 = vec![b'k'; 4_096];
    let exact_4095_nl = [vec![b'k'; 4_095], b"\n".to_vec()].concat();
    let over_4096_nl = [vec![b'k'; 4_096], b"\n".to_vec()].concat();

    let out_4096 = run_arlog_env(
        ws.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &["key", "export-recovery", "--wrap-passphrase-stdin"],
        Some(&exact_4096),
    );
    assert!(out_4096.status.success(), "4096 B stdin must be accepted");

    let out_4095_nl = run_arlog_env(
        ws.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &["key", "export-recovery", "--wrap-passphrase-stdin"],
        Some(&exact_4095_nl),
    );
    assert!(
        out_4095_nl.status.success(),
        "4095 B + LF stdin must be accepted"
    );

    let out_4097 = run_arlog_env(
        ws.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &["key", "export-recovery", "--wrap-passphrase-stdin"],
        Some(&over_4096_nl),
    );
    assert_eq!(out_4097.status.code(), Some(2), "4097 B stdin must exit 2");

    // Oversized env var (> 4096 B) -> exit 2
    let big_env = "x".repeat(4_097);
    let out_big_env = run_arlog_env(
        ws.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_str),
            ("ARLOG_POLICY_DIR", &pol_str),
            ("ARLOG_WRAP_PASSPHRASE", &big_env),
        ],
        &["key", "export-recovery"],
        None,
    );
    assert_eq!(out_big_env.status.code(), Some(2));

    // Double trailing newline `"pw\n\n"` strips at most ONE `\n` -> unwraps with `"pw\n"`, fails with `"pw"`.
    let out_dbl_nl = run_arlog_env(
        ws.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &["key", "export-recovery", "--wrap-passphrase-stdin"],
        Some(b"pw\n\n"),
    );
    assert!(out_dbl_nl.status.success());
    let tok_dbl_nl = String::from_utf8(out_dbl_nl.stdout)
        .unwrap()
        .trim()
        .to_owned();

    let unwrap_wrong = run_arlog_env(
        ws.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &[
            "key",
            "import-recovery",
            "--token",
            &tok_dbl_nl,
            "--passphrase",
            "pw",
        ],
        None,
    );
    assert!(
        !unwrap_wrong.status.success(),
        "single `pw` must not unwrap `pw\\n`"
    );

    let unwrap_exact = run_arlog_env(
        ws.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_str),
            ("ARLOG_POLICY_DIR", &pol_str),
            ("ARLOG_LOCK_PASSPHRASE", ""),
        ],
        &[
            "key",
            "import-recovery",
            "--token",
            &tok_dbl_nl,
            "--passphrase",
            "pw\n",
        ],
        None,
    );
    assert!(
        unwrap_exact.status.success(),
        "exact `pw\\n` with empty ARLOG_LOCK_PASSPHRASE must succeed: {}",
        String::from_utf8_lossy(&unwrap_exact.stderr)
    );

    // CLI `--wrap-passphrase-file` takes precedence over `ARLOG_WRAP_PASSPHRASE`
    let f_override = write_secret_file(secrets_dir.path(), "override.txt", b"file-wins\n", 0o600);
    let f_override_str = f_override.to_string_lossy().into_owned();
    let out_prec = run_arlog_env(
        ws.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_str),
            ("ARLOG_POLICY_DIR", &pol_str),
            ("ARLOG_WRAP_PASSPHRASE", "env-loses"),
        ],
        &[
            "key",
            "export-recovery",
            "--wrap-passphrase-file",
            &f_override_str,
        ],
        None,
    );
    assert!(out_prec.status.success());
    let tok_prec = String::from_utf8(out_prec.stdout)
        .unwrap()
        .trim()
        .to_owned();
    let imp_prec = run_arlog_env(
        ws.path(),
        &[
            ("ARLOG_KEYSTORE_DIR", &ks_str),
            ("ARLOG_POLICY_DIR", &pol_str),
        ],
        &[
            "key",
            "import-recovery",
            "--token",
            &tok_prec,
            "--passphrase",
            "file-wins",
        ],
        None,
    );
    assert!(
        imp_prec.status.success(),
        "CLI file must beat ARLOG_WRAP_PASSPHRASE"
    );

    // Additional CLI conflict oracles: export-root / import-root stdin conflict & revoke without --relay
    for bad_args in [
        vec![
            "key",
            "export-root",
            "--passphrase-stdin",
            "--wrap-passphrase-stdin",
        ],
        vec![
            "key",
            "import-root",
            "--token",
            "x",
            "--passphrase-stdin",
            "--lock-passphrase-stdin",
        ],
        vec![
            "machine",
            "revoke",
            "--id",
            "dev-bnd",
            "--reason",
            "test",
            "--passphrase-stdin",
        ],
    ] {
        let out = run_arlog_env(
            ws.path(),
            &[
                ("ARLOG_KEYSTORE_DIR", &ks_str),
                ("ARLOG_POLICY_DIR", &pol_str),
            ],
            &bad_args,
            Some(b"pw\n"),
        );
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {:?}",
            bad_args
        );
    }

    // Unix 0640 / 0604 passphrase file modes -> exit 2
    #[cfg(unix)]
    {
        for bad_mode in [0o640, 0o604] {
            let f = write_secret_file(
                secrets_dir.path(),
                &format!("bad_{bad_mode:o}.txt"),
                b"pw\n",
                bad_mode,
            );
            let p = f.to_string_lossy().into_owned();
            let out = run_arlog_env(
                ws.path(),
                &[
                    ("ARLOG_KEYSTORE_DIR", &ks_str),
                    ("ARLOG_POLICY_DIR", &pol_str),
                ],
                &["key", "export-recovery", "--wrap-passphrase-file", &p],
                None,
            );
            assert_eq!(
                out.status.code(),
                Some(2),
                "expected exit 2 for passphrase file mode {:04o}",
                bad_mode
            );
        }
    }
}
