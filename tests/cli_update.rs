use std::cell::RefCell;
use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;

use arlog::adapters::inbound::cli::args::UpdateArgs;
use arlog::adapters::inbound::cli::update::{
    BIN_NAME, MAX_CHECKSUMS_BYTES, UpdateError, UpdateTransport, matches_expected_version_output,
    parse_checksum_for_archive, run_update_with, validate_release_tag,
};
use arlog::adapters::inbound::cli::{EXIT_ERROR, EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, run_cli};
use tempfile::TempDir;

const TARGET_TRIPLE: &str = "x86_64-unknown-linux-musl";
const VALID_HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const VALID_HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct MockTransport {
    latest_tag: Result<String, String>,
    checksums_body: String,
    archive_bytes: Vec<u8>,
    computed_sha256: String,
    extracted_payload: ExtractMode,
    probed_version: Result<String, String>,
    calls: RefCell<Vec<String>>,
}

enum ExtractMode {
    RegularFile(Vec<u8>),
    #[cfg(unix)]
    SymlinkTo(PathBuf),
    Missing,
}

impl MockTransport {
    fn happy(version_tag: &str, binary_bytes: Vec<u8>) -> Self {
        let semver = version_tag.trim_start_matches('v');
        let archive_name = format!("{BIN_NAME}-{TARGET_TRIPLE}.tar.gz");
        Self {
            latest_tag: Ok(version_tag.to_owned()),
            checksums_body: format!("{VALID_HASH_A}  {archive_name}\n"),
            archive_bytes: b"fake-tar-gz-bytes".to_vec(),
            computed_sha256: VALID_HASH_A.to_owned(),
            extracted_payload: ExtractMode::RegularFile(binary_bytes),
            probed_version: Ok(format!("{BIN_NAME} {semver}")),
            calls: RefCell::new(Vec::new()),
        }
    }
}

impl UpdateTransport for MockTransport {
    fn resolve_latest_tag(&self) -> Result<String, UpdateError> {
        self.calls.borrow_mut().push("resolve_latest".to_owned());
        self.latest_tag.clone().map_err(UpdateError::Runtime)
    }

    fn download_file(&self, url: &str, dest: &Path, _max_bytes: u64) -> Result<(), UpdateError> {
        self.calls.borrow_mut().push(format!("download:{url}"));
        if url.ends_with("SHA256SUMS.txt") {
            fs::write(dest, self.checksums_body.as_bytes())
                .map_err(|e| UpdateError::Runtime(e.to_string()))?;
        } else {
            fs::write(dest, &self.archive_bytes)
                .map_err(|e| UpdateError::Runtime(e.to_string()))?;
        }
        Ok(())
    }

    fn compute_sha256(&self, _file: &Path) -> Result<String, UpdateError> {
        self.calls.borrow_mut().push("sha256".to_owned());
        Ok(self.computed_sha256.clone())
    }

    fn extract_binary(&self, _archive: &Path, staging_dir: &Path) -> Result<(), UpdateError> {
        self.calls.borrow_mut().push("extract".to_owned());
        let dest = staging_dir.join(BIN_NAME);
        match &self.extracted_payload {
            ExtractMode::RegularFile(bytes) => {
                fs::write(&dest, bytes).map_err(|e| UpdateError::Runtime(e.to_string()))?;
            }
            #[cfg(unix)]
            ExtractMode::SymlinkTo(target) => {
                std::os::unix::fs::symlink(target, &dest)
                    .map_err(|e| UpdateError::Runtime(e.to_string()))?;
            }
            ExtractMode::Missing => {}
        }
        Ok(())
    }

    fn probe_binary_version(&self, _binary: &Path) -> Result<String, UpdateError> {
        self.calls.borrow_mut().push("probe".to_owned());
        self.probed_version.clone().map_err(UpdateError::Integrity)
    }
}

fn exec_cli(cwd: &Path, args: &[&str]) -> (u8, String, String) {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("arlog");
    full.extend_from_slice(args);
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli(full, cwd, &mut out, &mut err);
    (
        code,
        String::from_utf8_lossy(&out).into_owned(),
        String::from_utf8_lossy(&err).into_owned(),
    )
}

/// O1: CLI flag validation (`--workspace`, `--branch`, `--check` conflicts, malformed `--version` tags)
/// fails closed with `EXIT_USAGE` (2) before any network or disk I/O.
#[test]
fn o1_cli_flag_validation_and_workspace_rejection() {
    let dir = TempDir::new().unwrap();

    // Global --workspace and --branch rejected on update
    let (code, _, stderr) = exec_cli(dir.path(), &["--workspace", "/tmp", "update", "--check"]);
    assert_eq!(code, EXIT_USAGE, "stderr: {stderr}");
    assert!(stderr.contains("--workspace"));

    let (code, _, stderr) = exec_cli(dir.path(), &["--branch", "main", "update", "--check"]);
    assert_eq!(code, EXIT_USAGE, "stderr: {stderr}");
    assert!(stderr.contains("--branch"));

    // --check conflicts with --force and --install-dir
    let (code, _, _) = exec_cli(dir.path(), &["update", "--check", "--force"]);
    assert_eq!(code, EXIT_USAGE);
    let (code, _, _) = exec_cli(dir.path(), &["update", "--check", "--install-dir", "/tmp"]);
    assert_eq!(code, EXIT_USAGE);

    // Malformed tags rejected before any transport calls
    for bad_tag in [
        "",
        "1.1.1",
        "v1.2",
        "v1.2.3.4",
        "v1.0.0/../evil",
        "v1.0.0?foo=bar",
        "v1.0.0-alpha",
        "v123456789.0.0",
        "v1.0.0\n",
    ] {
        let err = validate_release_tag(bad_tag).unwrap_err();
        assert_eq!(err.exit_code(), EXIT_USAGE, "tag `{bad_tag}`");

        let (code, _, _) = exec_cli(dir.path(), &["update", "--version", bad_tag, "--check"]);
        assert_eq!(code, EXIT_USAGE, "cli tag `{bad_tag}`");
    }

    assert_eq!(validate_release_tag("v1.1.1").unwrap(), "v1.1.1");
    assert!(matches_expected_version_output("arlog 1.1.1", "1.1.1"));
    assert!(!matches_expected_version_output("arlog 1.1.10", "1.1.1"));
    assert!(!matches_expected_version_output("other 1.1.1", "1.1.1"));
}

/// O2: `--check` and up-to-date short-circuit avoid archive downloads; `--force` overrides up-to-date.
#[test]
fn o2_check_mode_and_up_to_date_short_circuit() {
    let dir = TempDir::new().unwrap();
    let current_exe = dir.path().join(BIN_NAME);
    fs::write(&current_exe, b"old-binary").unwrap();

    // --check with newer version available does zero downloads
    let transport = MockTransport::happy("v1.2.0", b"new-binary".to_vec());
    let mut out = Vec::new();
    let code = run_update_with(
        UpdateArgs {
            version: None,
            check: true,
            force: false,
            install_dir: None,
        },
        "1.1.1",
        &current_exe,
        TARGET_TRIPLE,
        &transport,
        &mut out,
    )
    .unwrap();
    assert_eq!(code, EXIT_OK);
    let out_str = String::from_utf8(out).unwrap();
    assert!(out_str.contains("Update available: arlog v1.1.1 -> v1.2.0"));
    assert_eq!(*transport.calls.borrow(), vec!["resolve_latest".to_owned()]);
    assert_eq!(fs::read(&current_exe).unwrap(), b"old-binary");

    // Already up-to-date without --force skips downloads
    let transport2 = MockTransport::happy("v1.1.1", b"reinstalled-binary".to_vec());
    let mut out2 = Vec::new();
    let code2 = run_update_with(
        UpdateArgs {
            version: None,
            check: false,
            force: false,
            install_dir: None,
        },
        "1.1.1",
        &current_exe,
        TARGET_TRIPLE,
        &transport2,
        &mut out2,
    )
    .unwrap();
    assert_eq!(code2, EXIT_OK);
    assert!(
        String::from_utf8(out2)
            .unwrap()
            .contains("already up to date")
    );
    assert_eq!(
        *transport2.calls.borrow(),
        vec!["resolve_latest".to_owned()]
    );
    assert_eq!(fs::read(&current_exe).unwrap(), b"old-binary");

    // With --force, reinstalls even when already on target version
    let mut out3 = Vec::new();
    let code3 = run_update_with(
        UpdateArgs {
            version: Some("v1.1.1".to_owned()),
            check: false,
            force: true,
            install_dir: None,
        },
        "1.1.1",
        &current_exe,
        TARGET_TRIPLE,
        &transport2,
        &mut out3,
    )
    .unwrap();
    assert_eq!(code3, EXIT_OK);
    assert_eq!(fs::read(&current_exe).unwrap(), b"reinstalled-binary");
}

/// O3: Happy-path verified atomic swap replaces canonical `current_exe` and `--install-dir`,
/// sets mode 0o755 on Unix, and leaves zero leftover temp files.
#[test]
fn o3_happy_path_verified_atomic_swap_and_install_dir() {
    let dir = TempDir::new().unwrap();
    let real_bin = dir.path().join(BIN_NAME);
    fs::write(&real_bin, b"v1.0.0-old").unwrap();

    // Update through a symlink pointing to `real_bin` -> updates canonical target cleanly
    #[cfg(unix)]
    let invoked_exe = {
        let link = dir.path().join("arlog-link");
        std::os::unix::fs::symlink(&real_bin, &link).unwrap();
        link
    };
    #[cfg(not(unix))]
    let invoked_exe = real_bin.clone();

    let transport = MockTransport::happy("v1.1.1", b"v1.1.1-new-binary".to_vec());
    let mut out = Vec::new();
    let code = run_update_with(
        UpdateArgs {
            version: None,
            check: false,
            force: false,
            install_dir: None,
        },
        "1.0.0",
        &invoked_exe,
        TARGET_TRIPLE,
        &transport,
        &mut out,
    )
    .unwrap();
    assert_eq!(code, EXIT_OK);
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("Updated arlog to v1.1.1")
    );
    assert_eq!(fs::read(&real_bin).unwrap(), b"v1.1.1-new-binary");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&real_bin).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
    }

    // Verify --install-dir writes to override directory without touching original binary
    let alt_dir = TempDir::new().unwrap();
    let transport_alt = MockTransport::happy("v1.1.2", b"v1.1.2-alt".to_vec());
    let mut out_alt = Vec::new();
    let code_alt = run_update_with(
        UpdateArgs {
            version: Some("v1.1.2".to_owned()),
            check: false,
            force: false,
            install_dir: Some(alt_dir.path().to_path_buf()),
        },
        "1.1.1",
        &real_bin,
        TARGET_TRIPLE,
        &transport_alt,
        &mut out_alt,
    )
    .unwrap();
    assert_eq!(code_alt, EXIT_OK);
    assert_eq!(
        fs::read(alt_dir.path().join(BIN_NAME)).unwrap(),
        b"v1.1.2-alt"
    );
    assert_eq!(fs::read(&real_bin).unwrap(), b"v1.1.1-new-binary");

    // Ensure zero leftover temp files in alt_dir
    let entries: Vec<_> = fs::read_dir(alt_dir.path()).unwrap().collect();
    assert_eq!(entries.len(), 1);
}

/// O4: SHA-256 mismatch, missing entry, conflicting duplicate entries, and oversized SHA256SUMS.txt
/// all fail closed with `EXIT_INTEGRITY` (3) and leave existing binary byte-for-byte unchanged.
#[test]
fn o4_sha256_tamper_missing_entry_and_oversized_checksums_fail_closed() {
    let dir = TempDir::new().unwrap();
    let current_exe = dir.path().join(BIN_NAME);
    fs::write(&current_exe, b"trusted-original").unwrap();
    let archive_name = format!("{BIN_NAME}-{TARGET_TRIPLE}.tar.gz");

    // 1. SHA-256 mismatch
    let mut t1 = MockTransport::happy("v1.1.1", b"evil-bin".to_vec());
    t1.computed_sha256 = VALID_HASH_B.to_owned();
    let err1 = run_update_with(
        UpdateArgs {
            version: None,
            check: false,
            force: false,
            install_dir: None,
        },
        "1.0.0",
        &current_exe,
        TARGET_TRIPLE,
        &t1,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(err1.exit_code(), EXIT_INTEGRITY);
    assert!(err1.to_string().contains("checksum mismatch"));
    assert_eq!(fs::read(&current_exe).unwrap(), b"trusted-original");

    // 2. Missing entry in SHA256SUMS.txt
    let mut t2 = MockTransport::happy("v1.1.1", b"evil-bin".to_vec());
    t2.checksums_body = format!("{VALID_HASH_A}  arlog-other-target.tar.gz\n");
    let err2 = run_update_with(
        UpdateArgs {
            version: None,
            check: false,
            force: false,
            install_dir: None,
        },
        "1.0.0",
        &current_exe,
        TARGET_TRIPLE,
        &t2,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(err2.exit_code(), EXIT_INTEGRITY);
    assert_eq!(fs::read(&current_exe).unwrap(), b"trusted-original");

    // 3. Conflicting duplicate checksum entries
    let dup = format!("{VALID_HASH_A}  {archive_name}\n{VALID_HASH_B}  *{archive_name}\n");
    let err_dup = parse_checksum_for_archive(&dup, &archive_name).unwrap_err();
    assert_eq!(err_dup.exit_code(), EXIT_INTEGRITY);
    assert!(err_dup.to_string().contains("conflicting"));

    // 4. Oversized SHA256SUMS.txt (> 64 KiB)
    let mut t3 = MockTransport::happy("v1.1.1", b"evil-bin".to_vec());
    t3.checksums_body = "x".repeat(MAX_CHECKSUMS_BYTES as usize + 64);
    let err3 = run_update_with(
        UpdateArgs {
            version: None,
            check: false,
            force: false,
            install_dir: None,
        },
        "1.0.0",
        &current_exe,
        TARGET_TRIPLE,
        &t3,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(err3.exit_code(), EXIT_INTEGRITY);
    assert_eq!(fs::read(&current_exe).unwrap(), b"trusted-original");
}

/// O5: Extracted symlink, missing binary, or mismatched `--version` smoke-test all abort before
/// atomic swap with `EXIT_INTEGRITY` (3) leaving original binary intact and zero temp files.
#[test]
fn o5_symlink_binary_and_bad_version_smoke_test_abort_before_swap() {
    let dir = TempDir::new().unwrap();
    let current_exe = dir.path().join(BIN_NAME);
    fs::write(&current_exe, b"known-good").unwrap();

    // 1. Symlink extracted instead of regular file (Unix)
    #[cfg(unix)]
    {
        let mut t_sym = MockTransport::happy("v1.1.1", Vec::new());
        t_sym.extracted_payload = ExtractMode::SymlinkTo(PathBuf::from("/etc/passwd"));
        let err = run_update_with(
            UpdateArgs {
                version: None,
                check: false,
                force: false,
                install_dir: None,
            },
            "1.0.0",
            &current_exe,
            TARGET_TRIPLE,
            &t_sym,
            &mut Vec::new(),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), EXIT_INTEGRITY);
        assert!(err.to_string().contains("symlinks are forbidden"));
        assert_eq!(fs::read(&current_exe).unwrap(), b"known-good");
    }

    // 2. Missing binary in archive
    let mut t_miss = MockTransport::happy("v1.1.1", Vec::new());
    t_miss.extracted_payload = ExtractMode::Missing;
    let err_miss = run_update_with(
        UpdateArgs {
            version: None,
            check: false,
            force: false,
            install_dir: None,
        },
        "1.0.0",
        &current_exe,
        TARGET_TRIPLE,
        &t_miss,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(err_miss.exit_code(), EXIT_INTEGRITY);

    // 3. Staged binary prints wrong version (e.g. `arlog 0.0.1` or `arlog 1.1.10`)
    let mut t_ver = MockTransport::happy("v1.1.1", b"wrong-ver-bin".to_vec());
    t_ver.probed_version = Ok("arlog 1.1.10".to_owned());
    let err_ver = run_update_with(
        UpdateArgs {
            version: None,
            check: false,
            force: false,
            install_dir: None,
        },
        "1.0.0",
        &current_exe,
        TARGET_TRIPLE,
        &t_ver,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(err_ver.exit_code(), EXIT_INTEGRITY);
    assert!(err_ver.to_string().contains("--version"));
    assert_eq!(fs::read(&current_exe).unwrap(), b"known-good");

    // Zero leftover temp files in destination directory
    let entries: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(entries.len(), 1);
}

/// O6: Works outside any `.arlog/` workspace, rejects missing `--install-dir` (`EXIT_ERROR`),
/// and verifies real `SystemCurlTransport` local SHA-256 + tar + `--version` helpers end-to-end.
#[test]
fn o6_works_outside_arlog_workspace_and_real_local_helpers() {
    let empty_dir = TempDir::new().unwrap();

    // `arlog update --help` succeeds outside any `.arlog/` directory
    let (code, stdout, stderr) = exec_cli(empty_dir.path(), &["update", "--help"]);
    assert_eq!(code, EXIT_OK, "stderr: {stderr}");
    assert!(stdout.contains("--version"));
    assert!(stdout.contains("--check"));
    assert!(stdout.contains("--force"));
    assert!(stdout.contains("--install-dir"));

    // Non-existent --install-dir fails cleanly with EXIT_ERROR (1)
    let missing_dir = empty_dir.path().join("does-not-exist");
    let current_exe = empty_dir.path().join(BIN_NAME);
    fs::write(&current_exe, b"orig").unwrap();
    let t = MockTransport::happy("v1.1.1", b"new".to_vec());
    let err = run_update_with(
        UpdateArgs {
            version: Some("v1.1.1".to_owned()),
            check: false,
            force: false,
            install_dir: Some(missing_dir),
        },
        "1.0.0",
        &current_exe,
        TARGET_TRIPLE,
        &t,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(err.exit_code(), EXIT_ERROR);

    // Exercise real SystemCurlTransport::compute_sha256, extract_binary, and probe_binary_version
    // on a real local tar.gz containing an executable script (zero network calls)
    #[cfg(unix)]
    {
        use arlog::adapters::inbound::cli::update::SystemCurlTransport;
        use std::os::unix::fs::PermissionsExt;

        let work = TempDir::new().unwrap();
        let src_bin = work.path().join(BIN_NAME);
        fs::write(&src_bin, "#!/bin/sh\necho 'arlog 1.1.1'\n").unwrap();
        fs::set_permissions(&src_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let archive = work.path().join("arlog.tar.gz");
        let tar_ok = Command::new("tar")
            .arg("-czf")
            .arg(&archive)
            .arg("-C")
            .arg(work.path())
            .arg(BIN_NAME)
            .status()
            .unwrap();
        assert!(tar_ok.success());

        let sys = SystemCurlTransport;
        let hash = sys.compute_sha256(&archive).unwrap();
        assert_eq!(hash.len(), 64);

        let extract_dir = work.path().join("out");
        fs::create_dir(&extract_dir).unwrap();
        sys.extract_binary(&archive, &extract_dir).unwrap();

        let probed = sys
            .probe_binary_version(&extract_dir.join(BIN_NAME))
            .unwrap();
        assert!(matches_expected_version_output(&probed, "1.1.1"));

        // Untrusted URL rejected before invoking curl
        let bad_url_err = sys
            .download_file(
                "http://evil.example.com/arlog.tar.gz",
                &work.path().join("nope"),
                1024,
            )
            .unwrap_err();
        assert_eq!(bad_url_err.exit_code(), EXIT_INTEGRITY);
    }
}

/// RT-1: Malicious remote redirect tag and zero-byte archive/binary artifacts fail closed with
/// `EXIT_INTEGRITY` (3) without touching the installed binary.
#[test]
fn rt_malicious_remote_tag_and_zero_byte_artifacts_fail_closed() {
    let dir = TempDir::new().unwrap();
    let current_exe = dir.path().join(BIN_NAME);
    fs::write(&current_exe, b"original-bin").unwrap();

    // 1. Malicious remote latest tag fails closed with EXIT_INTEGRITY (3) and zero downloads
    let mut t_bad_tag = MockTransport::happy("v1.1.1", b"x".to_vec());
    t_bad_tag.latest_tag = Ok("v1.1.1/../evil".to_owned());
    let err_tag = run_update_with(
        UpdateArgs {
            version: None,
            check: false,
            force: false,
            install_dir: None,
        },
        "1.0.0",
        &current_exe,
        TARGET_TRIPLE,
        &t_bad_tag,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(err_tag.exit_code(), EXIT_INTEGRITY);
    assert_eq!(*t_bad_tag.calls.borrow(), vec!["resolve_latest".to_owned()]);
    assert_eq!(fs::read(&current_exe).unwrap(), b"original-bin");

    // 2. Zero-byte archive rejected with EXIT_INTEGRITY (3)
    let mut t_zero_arc = MockTransport::happy("v1.1.1", b"x".to_vec());
    t_zero_arc.archive_bytes = Vec::new();
    let err_arc = run_update_with(
        UpdateArgs {
            version: None,
            check: false,
            force: false,
            install_dir: None,
        },
        "1.0.0",
        &current_exe,
        TARGET_TRIPLE,
        &t_zero_arc,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(err_arc.exit_code(), EXIT_INTEGRITY);
    assert_eq!(fs::read(&current_exe).unwrap(), b"original-bin");

    // 3. Zero-byte extracted binary rejected with EXIT_INTEGRITY (3)
    let t_zero_bin = MockTransport::happy("v1.1.1", Vec::new());
    let err_bin = run_update_with(
        UpdateArgs {
            version: None,
            check: false,
            force: false,
            install_dir: None,
        },
        "1.0.0",
        &current_exe,
        TARGET_TRIPLE,
        &t_zero_bin,
        &mut Vec::new(),
    )
    .unwrap_err();
    assert_eq!(err_bin.exit_code(), EXIT_INTEGRITY);
    assert_eq!(fs::read(&current_exe).unwrap(), b"original-bin");
}
