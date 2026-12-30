use std::cell::RefCell;
use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Command;

use arlog::adapters::inbound::cli::args::UpdateArgs;
use arlog::adapters::inbound::cli::update::{
    ArchiveFormat, BIN_NAME, MAX_CHECKSUMS_BYTES, ReleaseTarget, UpdateError, UpdateTransport,
    WINDOWS_BIN_NAME, compute_file_sha256, matches_expected_version_output,
    parse_checksum_for_archive, replace_target_binary, resolve_windows_tool_in, run_update_with,
    validate_release_tag,
};
use arlog::adapters::inbound::cli::{EXIT_ERROR, EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, run_cli};
use tempfile::TempDir;

const TARGET_TRIPLE: &str = "x86_64-unknown-linux-musl";
const WINDOWS_TARGET_TRIPLE: &str = "x86_64-pc-windows-msvc";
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
        Self::happy_for_target(TARGET_TRIPLE, version_tag, binary_bytes)
    }

    fn happy_for_target(target_triple: &str, version_tag: &str, binary_bytes: Vec<u8>) -> Self {
        let target = ReleaseTarget::from_triple(target_triple).unwrap();
        let semver = version_tag.trim_start_matches('v');
        let archive_name = target.archive_name();
        Self {
            latest_tag: Ok(version_tag.to_owned()),
            checksums_body: format!("{VALID_HASH_A}  {archive_name}\n"),
            archive_bytes: b"fake-archive-bytes".to_vec(),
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

    fn extract_binary(
        &self,
        _archive: &Path,
        staging_dir: &Path,
        target: &ReleaseTarget,
    ) -> Result<(), UpdateError> {
        self.calls
            .borrow_mut()
            .push(format!("extract:{}", target.binary_name));
        let dest = staging_dir.join(target.binary_name);
        match &self.extracted_payload {
            ExtractMode::RegularFile(bytes) => {
                fs::write(&dest, bytes).map_err(|e| UpdateError::Runtime(e.to_string()))?;
            }
            #[cfg(unix)]
            ExtractMode::SymlinkTo(target_path) => {
                std::os::unix::fs::symlink(target_path, &dest)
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
        let target = ReleaseTarget::from_triple(TARGET_TRIPLE).unwrap();
        sys.extract_binary(&archive, &extract_dir, &target).unwrap();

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

/// Slice 43 O1: In-process streaming SHA-256 matches NIST vectors, handles multi-chunk streams,
/// and rejects zero-byte files, oversized files, and symlinks with `EXIT_INTEGRITY` (3).
#[test]
fn s43_o1_in_process_streaming_sha256_bounds_and_vectors() {
    let dir = TempDir::new().unwrap();

    // Known NIST SHA-256 vector for "abc"
    let abc_path = dir.path().join("abc.bin");
    fs::write(&abc_path, b"abc").unwrap();
    let digest = compute_file_sha256(&abc_path, 1024).unwrap();
    assert_eq!(
        digest,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // Multi-chunk streaming (> 64 KiB buffer) stays bounded and deterministic
    let multi_path = dir.path().join("multi.bin");
    let multi_data = vec![b'A'; 150_000];
    fs::write(&multi_path, &multi_data).unwrap();
    let d1 = compute_file_sha256(&multi_path, 200_000).unwrap();
    let d2 = compute_file_sha256(&multi_path, 200_000).unwrap();
    assert_eq!(d1.len(), 64);
    assert_eq!(d1, d2);

    // Oversized file fails closed with EXIT_INTEGRITY (3)
    let over_err = compute_file_sha256(&multi_path, 100_000).unwrap_err();
    assert_eq!(over_err.exit_code(), EXIT_INTEGRITY);

    // Zero-byte file fails closed with EXIT_INTEGRITY (3)
    let empty_path = dir.path().join("empty.bin");
    fs::write(&empty_path, b"").unwrap();
    let empty_err = compute_file_sha256(&empty_path, 1024).unwrap_err();
    assert_eq!(empty_err.exit_code(), EXIT_INTEGRITY);

    // Symlink fails closed with EXIT_INTEGRITY (3)
    #[cfg(unix)]
    {
        let link_path = dir.path().join("link.bin");
        std::os::unix::fs::symlink(&abc_path, &link_path).unwrap();
        let sym_err = compute_file_sha256(&link_path, 1024).unwrap_err();
        assert_eq!(sym_err.exit_code(), EXIT_INTEGRITY);
    }
}

/// Slice 43 O2: Windows `x86_64-pc-windows-msvc` `.zip` target workflow fetches `.zip`, extracts
/// `arlog.exe`, cleans stale `arlog.exe.old`, supports `--install-dir`, and rejects unknown targets.
#[test]
fn s43_o2_windows_zip_target_workflow_and_stale_backup_cleanup() {
    let target = ReleaseTarget::from_triple(WINDOWS_TARGET_TRIPLE).unwrap();
    assert_eq!(target.archive_format, ArchiveFormat::Zip);
    assert_eq!(target.binary_name, WINDOWS_BIN_NAME);
    assert!(target.uses_rename_aside);
    assert_eq!(target.archive_name(), "arlog-x86_64-pc-windows-msvc.zip");

    // Unsupported target fails closed before network I/O
    let bad_target = ReleaseTarget::from_triple("aarch64-pc-windows-msvc").unwrap_err();
    assert_eq!(bad_target.exit_code(), EXIT_ERROR);

    let dir = TempDir::new().unwrap();
    let current_exe = dir.path().join(WINDOWS_BIN_NAME);
    let stale_backup = ReleaseTarget::backup_path_for(&current_exe);
    assert_eq!(
        stale_backup.file_name().unwrap().to_str().unwrap(),
        "arlog.exe.old"
    );
    fs::write(&current_exe, b"v2.3.3-old-exe").unwrap();
    fs::write(&stale_backup, b"v2.3.2-stale-old").unwrap();

    let transport = MockTransport::happy_for_target(
        WINDOWS_TARGET_TRIPLE,
        "v2.4.0",
        b"v2.4.0-new-exe".to_vec(),
    );
    let mut out = Vec::new();
    let code = run_update_with(
        UpdateArgs {
            version: None,
            check: false,
            force: false,
            install_dir: None,
        },
        "2.3.3",
        &current_exe,
        WINDOWS_TARGET_TRIPLE,
        &transport,
        &mut out,
    )
    .unwrap();
    assert_eq!(code, EXIT_OK);
    assert!(
        String::from_utf8(out)
            .unwrap()
            .contains("Updated arlog to v2.4.0")
    );
    assert_eq!(fs::read(&current_exe).unwrap(), b"v2.4.0-new-exe");
    assert!(!stale_backup.exists(), "unlocked backup must be cleaned up");
    assert!(
        transport
            .calls
            .borrow()
            .iter()
            .any(|c| c.ends_with("arlog-x86_64-pc-windows-msvc.zip"))
    );
    assert!(
        transport
            .calls
            .borrow()
            .iter()
            .any(|c| c == "extract:arlog.exe")
    );

    // Zero leftover temp/backup files in target dir
    let entries: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
    assert_eq!(entries.len(), 1);

    // Fresh --install-dir install writes `arlog.exe` cleanly
    let fresh_dir = TempDir::new().unwrap();
    let transport_fresh = MockTransport::happy_for_target(
        WINDOWS_TARGET_TRIPLE,
        "v2.4.0",
        b"v2.4.0-fresh-exe".to_vec(),
    );
    let mut out_fresh = Vec::new();
    let code_fresh = run_update_with(
        UpdateArgs {
            version: Some("v2.4.0".to_owned()),
            check: false,
            force: false,
            install_dir: Some(fresh_dir.path().to_path_buf()),
        },
        "2.3.3",
        &current_exe,
        WINDOWS_TARGET_TRIPLE,
        &transport_fresh,
        &mut out_fresh,
    )
    .unwrap();
    assert_eq!(code_fresh, EXIT_OK);
    assert_eq!(
        fs::read(fresh_dir.path().join(WINDOWS_BIN_NAME)).unwrap(),
        b"v2.4.0-fresh-exe"
    );
    assert_eq!(fs::read_dir(fresh_dir.path()).unwrap().count(), 1);
}

/// Slice 43 O3: Rename-aside swap fails closed before mutating live binary when `.old` is blocked,
/// and automatically rolls back live binary if moving the staged binary into place fails.
#[test]
fn s43_o3_windows_rename_aside_locked_backup_guard_and_rollback() {
    let dir = TempDir::new().unwrap();
    let target_exe = dir.path().join(WINDOWS_BIN_NAME);
    let backup_exe = ReleaseTarget::backup_path_for(&target_exe);
    fs::write(&target_exe, b"live-good-binary").unwrap();

    // 1. Non-regular/unremovable `.old` (directory) fails closed BEFORE touching target_exe
    fs::create_dir(&backup_exe).unwrap();
    let staged1 = tempfile::Builder::new()
        .prefix(".arlog-stage-")
        .suffix(".exe")
        .tempfile_in(dir.path())
        .unwrap();
    fs::write(staged1.path(), b"candidate-new").unwrap();
    let err_blocked =
        replace_target_binary(staged1.into_temp_path(), &target_exe, true).unwrap_err();
    assert_eq!(err_blocked.exit_code(), EXIT_ERROR);
    assert!(err_blocked.to_string().contains("not a regular file"));
    assert_eq!(fs::read(&target_exe).unwrap(), b"live-good-binary");
    fs::remove_dir(&backup_exe).unwrap();

    // 2. Persist failure after renaming live -> `.old` rolls back `.old` -> live automatically
    let staged2 = tempfile::Builder::new()
        .prefix(".arlog-stage-")
        .suffix(".exe")
        .tempfile_in(dir.path())
        .unwrap();
    let temp_path = staged2.into_temp_path();
    // Delete the staged file before swap so `rename(live -> .old)` succeeds and `persist` fails.
    fs::remove_file(&temp_path).unwrap();
    let err_rollback = replace_target_binary(temp_path, &target_exe, true).unwrap_err();
    assert_eq!(err_rollback.exit_code(), EXIT_ERROR);
    assert!(
        err_rollback
            .to_string()
            .contains("original binary restored"),
        "unexpected error: {err_rollback}"
    );
    assert_eq!(fs::read(&target_exe).unwrap(), b"live-good-binary");
    assert!(!backup_exe.exists());
}

/// Slice 43 O4: Windows tool resolver prefers `%SystemRoot%\System32` over CWD/PATH and skips
/// empty, relative, and CWD PATH entries to prevent workspace binary shadowing.
#[test]
fn s43_o4_windows_system32_tool_resolver_blocks_cwd_shadowing() {
    let dir = TempDir::new().unwrap();
    let sysroot = dir.path().join("Windows");
    let sys32 = sysroot.join("System32");
    let cwd = dir.path().join("evil-repo");
    let safe_bin = dir.path().join("safe-bin");
    fs::create_dir_all(&sys32).unwrap();
    fs::create_dir_all(&cwd).unwrap();
    fs::create_dir_all(&safe_bin).unwrap();

    let trusted_curl = sys32.join("curl.exe");
    let evil_curl = cwd.join("curl.exe");
    let fallback_tar = safe_bin.join("tar.exe");
    let evil_tar = cwd.join("tar.exe");
    fs::write(&trusted_curl, b"sys32-curl").unwrap();
    fs::write(&evil_curl, b"evil-curl").unwrap();
    fs::write(&fallback_tar, b"safe-tar").unwrap();
    fs::write(&evil_tar, b"evil-tar").unwrap();

    let path_env =
        std::env::join_paths([Path::new("."), cwd.as_path(), safe_bin.as_path()]).unwrap();

    // 1. System32 wins over CWD and PATH
    let resolved_curl =
        resolve_windows_tool_in("curl.exe", Some(&sysroot), Some(&path_env), Some(&cwd)).unwrap();
    assert_eq!(resolved_curl, trusted_curl);

    // 2. When absent from System32, relative `.` and CWD are skipped; safe absolute PATH dir wins
    let resolved_tar =
        resolve_windows_tool_in("tar.exe", Some(&sysroot), Some(&path_env), Some(&cwd)).unwrap();
    assert_eq!(resolved_tar, fs::canonicalize(&fallback_tar).unwrap());

    // 3. Tool present ONLY in CWD fails closed with EXIT_ERROR (1)
    let cwd_only_path =
        std::env::join_paths([Path::new(""), Path::new("."), cwd.as_path()]).unwrap();
    let err_missing =
        resolve_windows_tool_in("tar.exe", Some(&sysroot), Some(&cwd_only_path), Some(&cwd))
            .unwrap_err();
    assert_eq!(err_missing.exit_code(), EXIT_ERROR);

    // 4. Invalid tool names with path traversal fail closed with EXIT_USAGE (2)
    let err_bad = resolve_windows_tool_in("../curl.exe", Some(&sysroot), None, None).unwrap_err();
    assert_eq!(err_bad.exit_code(), EXIT_USAGE);
}

/// Slice 43 O5: Release workflow, `install.ps1`, `ADR-0004`, `v2.4.0` package metadata, and
/// embedded skill/reference caps stay in strict lockstep.
#[test]
fn s43_o5_release_workflow_install_ps1_adr0004_and_v2_4_0_hygiene() {
    use arlog::adapters::inbound::cli::skill::{EMBEDDED_ARLOG_CLI_REF, EMBEDDED_ARLOG_OPS_SKILL};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"));

    let release_yml =
        fs::read_to_string(root.join(".github/workflows/release.yml")).expect("read release.yml");
    for needle in [
        "x86_64-pc-windows-msvc",
        "windows-latest",
        "Compress-Archive",
        "Get-FileHash",
        "arlog.exe",
        "LICENSE",
        "release-assets/arlog-*.zip",
        "release-assets/arlog-*.tar.gz",
        "release-assets/SHA256SUMS.txt",
    ] {
        assert!(
            release_yml.contains(needle),
            "release.yml missing `{needle}`"
        );
    }

    let install_ps1 = fs::read_to_string(root.join("install.ps1")).expect("read install.ps1");
    for needle in [
        "Tls12",
        "https://github.com/$Repo/releases",
        "x86_64-pc-windows-msvc",
        "LOCALAPPDATA",
        "arlog\\bin",
        "Get-FileHash",
        "ZipFile",
        "33554432",
        "65536",
        "-AddToPath",
        "--version",
        ".old",
    ] {
        assert!(
            install_ps1.contains(needle),
            "install.ps1 missing `{needle}`"
        );
    }

    let adr0004 =
        fs::read_to_string(root.join("docs/adr/0004-cli-self-update.md")).expect("read ADR-0004");
    assert!(adr0004.contains("sha2"));
    assert!(adr0004.contains("System32"));
    assert!(adr0004.contains("arlog.exe.old"));

    let pkg_version = env!("CARGO_PKG_VERSION");
    let cargo_toml = fs::read_to_string(root.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(cargo_toml.contains(&format!("version = \"{pkg_version}\"")));
    assert!(cargo_toml.contains("sha2 = \"0.10\""));

    let changelog = fs::read_to_string(root.join("CHANGELOG.md")).expect("read CHANGELOG.md");
    assert!(changelog.contains("## `v2.4.0`"));

    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    assert!(readme.contains("install.ps1"));
    assert!(readme.contains(&format!("v{pkg_version}")));

    assert!(EMBEDDED_ARLOG_OPS_SKILL.len() <= 5_500);
    assert!(EMBEDDED_ARLOG_CLI_REF.len() <= 16_384);
}

/// Slice 43 RT-1: Adversarial tests for F1-F8 red-team findings:
/// - F4: Empty, relative, and symlinked `SystemRoot`/`System32`/tool paths, plus `:` and `\0` tool names.
/// - F6: Exact `compute_file_sha256` bounds (`max_bytes` vs `max_bytes + 1`, directory/missing),
///   and `replace_target_binary` validates `target_path` BEFORE removing `backup_path` + rejects symlink `.old`.
/// - F1/F2/F3/F7/F8: `install.ps1` and `release.yml` hardening invariants (+ Windows PowerShell AST parse).
#[test]
fn s43_rt_hardening_remediation_regressions() {
    let dir = TempDir::new().unwrap();

    // F4: Empty/relative SystemRoot and `:` / `\0` tool names fail closed
    for bad_tool in [
        "",
        "C:curl.exe",
        "curl.exe:ads",
        "curl\0.exe",
        "a/b",
        "a\\b",
    ] {
        let err = resolve_windows_tool_in(bad_tool, None, None, None).unwrap_err();
        assert_eq!(err.exit_code(), EXIT_USAGE, "bad tool `{bad_tool:?}`");
    }
    let err_empty_root =
        resolve_windows_tool_in("curl.exe", Some(Path::new("")), None, None).unwrap_err();
    assert_eq!(err_empty_root.exit_code(), EXIT_ERROR);
    let err_rel_root =
        resolve_windows_tool_in("curl.exe", Some(Path::new(".")), None, None).unwrap_err();
    assert_eq!(err_rel_root.exit_code(), EXIT_ERROR);

    #[cfg(unix)]
    {
        // F4: Symlinked SystemRoot, symlinked System32, and symlinked tool are all rejected
        let real_root = dir.path().join("real-root");
        let real_sys32 = real_root.join("System32");
        fs::create_dir_all(&real_sys32).unwrap();
        let real_bin = real_sys32.join("curl.exe");
        fs::write(&real_bin, b"curl").unwrap();

        let sym_root = dir.path().join("sym-root");
        std::os::unix::fs::symlink(&real_root, &sym_root).unwrap();
        assert_eq!(
            resolve_windows_tool_in("curl.exe", Some(&sym_root), None, None)
                .unwrap_err()
                .exit_code(),
            EXIT_ERROR
        );

        let root_with_sym_sys32 = dir.path().join("root-sym-sys32");
        fs::create_dir_all(&root_with_sym_sys32).unwrap();
        std::os::unix::fs::symlink(&real_sys32, root_with_sym_sys32.join("System32")).unwrap();
        assert_eq!(
            resolve_windows_tool_in("curl.exe", Some(&root_with_sym_sys32), None, None)
                .unwrap_err()
                .exit_code(),
            EXIT_ERROR
        );

        let root_with_sym_bin = dir.path().join("root-sym-bin");
        fs::create_dir_all(root_with_sym_bin.join("System32")).unwrap();
        std::os::unix::fs::symlink(&real_bin, root_with_sym_bin.join("System32/curl.exe")).unwrap();
        assert_eq!(
            resolve_windows_tool_in("curl.exe", Some(&root_with_sym_bin), None, None)
                .unwrap_err()
                .exit_code(),
            EXIT_ERROR
        );
    }

    // F6: Exact `compute_file_sha256` max_bytes boundary + directory + missing
    let exact_file = dir.path().join("exact.bin");
    fs::write(&exact_file, vec![0x5a_u8; 64]).unwrap();
    assert_eq!(compute_file_sha256(&exact_file, 64).unwrap().len(), 64);
    assert_eq!(
        compute_file_sha256(&exact_file, 63)
            .unwrap_err()
            .exit_code(),
        EXIT_INTEGRITY
    );
    assert_eq!(
        compute_file_sha256(dir.path(), 1024)
            .unwrap_err()
            .exit_code(),
        EXIT_INTEGRITY
    );
    assert_eq!(
        compute_file_sha256(&dir.path().join("missing.bin"), 1024)
            .unwrap_err()
            .exit_code(),
        EXIT_ERROR
    );

    // F6: replace_target_binary validates target_path BEFORE touching backup_path
    #[cfg(unix)]
    {
        let swap_dir = TempDir::new().unwrap();
        let target_exe = swap_dir.path().join(WINDOWS_BIN_NAME);
        let backup_exe = ReleaseTarget::backup_path_for(&target_exe);
        let external = swap_dir.path().join("outside.bin");
        fs::write(&external, b"do-not-delete").unwrap();
        fs::write(&backup_exe, b"keep-me-intact").unwrap();
        std::os::unix::fs::symlink(&external, &target_exe).unwrap();

        let staged = tempfile::Builder::new()
            .prefix(".arlog-stage-")
            .suffix(".exe")
            .tempfile_in(swap_dir.path())
            .unwrap();
        fs::write(staged.path(), b"new-bin").unwrap();
        let err = replace_target_binary(staged.into_temp_path(), &target_exe, true).unwrap_err();
        assert_eq!(err.exit_code(), EXIT_ERROR);
        assert_eq!(
            fs::read(&backup_exe).unwrap(),
            b"keep-me-intact",
            "backup_path must NOT be deleted when target_path validation fails"
        );

        // Symlink backup_path is rejected without deleting its link target
        fs::remove_file(&target_exe).unwrap();
        fs::remove_file(&backup_exe).unwrap();
        fs::write(&target_exe, b"live-bin").unwrap();
        std::os::unix::fs::symlink(&external, &backup_exe).unwrap();
        let staged2 = tempfile::Builder::new()
            .prefix(".arlog-stage-")
            .suffix(".exe")
            .tempfile_in(swap_dir.path())
            .unwrap();
        fs::write(staged2.path(), b"new-bin-2").unwrap();
        let err2 = replace_target_binary(staged2.into_temp_path(), &target_exe, true).unwrap_err();
        assert_eq!(err2.exit_code(), EXIT_ERROR);
        assert_eq!(fs::read(&external).unwrap(), b"do-not-delete");
        assert_eq!(fs::read(&target_exe).unwrap(), b"live-bin");
    }

    // F1/F2/F3/F7/F8: Hardened `install.ps1`, `release.yml`, and docs assertions
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let install_ps1 = fs::read_to_string(root.join("install.ps1")).expect("read install.ps1");
    for needle in [
        "[AllowEmptyString()]",
        "DoNotExpandEnvironmentNames",
        "ExpandEnvironmentVariables",
        "AllowAutoRedirect = $false",
        "$ConnectTimeoutMs = 10000",
        "$TotalTimeoutMs = 60000",
        "Stopwatch",
        "UTF8Encoding($false, $true)",
        "$matchedEntries",
        "RedirectStandardOutput = $true",
        "Get-Item -LiteralPath $targetExe -Force -ErrorAction SilentlyContinue",
    ] {
        assert!(
            install_ps1.contains(needle),
            "install.ps1 missing hardening guard `{needle}`"
        );
    }

    let release_yml =
        fs::read_to_string(root.join(".github/workflows/release.yml")).expect("read release.yml");
    assert!(release_yml.contains("System32\\tar.exe"));

    let cli_ref = fs::read_to_string(root.join("docs/guides/cli-reference.md"))
        .expect("read cli-reference.md");
    assert!(cli_ref.contains("arlog suite add default -- cargo test"));
    assert!(!cli_ref.contains("--step"));

    // On Windows CI, AST-parse `install.ps1` with PowerShell to verify zero syntax errors
    #[cfg(windows)]
    {
        let script = root.join("install.ps1");
        let ps_cmd = format!(
            "$e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile('{}',[ref]$null,[ref]$e); if ($e.Count -gt 0) {{ $e | Out-String | Write-Error; exit 1 }}",
            script.display()
        );
        let status = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
            .status()
            .expect("invoke powershell.exe");
        assert!(status.success(), "install.ps1 failed PowerShell AST parse");
    }
}
