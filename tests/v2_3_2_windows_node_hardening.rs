#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use arlog::adapters::outbound::crypto::FileKeystore;
use arlog::adapters::outbound::policy_seal::{
    resolve_user_config_dir_with_legacy, verify_workspace_policy_seal_with_dirs,
    write_workspace_policy_seal,
};
use arlog::adapters::outbound::sync_remote::SyncRemoteStore;
use arlog::adapters::outbound::verifier::{
    normalize_windows_exec_path, resolve_windows_program_in_paths,
};
use arlog::adapters::outbound::{
    Blake3Hasher, FileStore, OsProofVerifier, RegexRedactor, SystemClock,
};
use arlog::core::domain::{
    A2HIntent, AllowlistRule, AuthorityTier, Config, EventDetail, HumanRequestInput,
    MAX_WINDOWS_PATH_ENTRIES, PolicySealStatus, ProofEnvMode, ProofEnvPolicy, ProofSandboxConfig,
    WINDOWS_SAFE_ENV_BASELINE, contains_cmd_metachar, find_suspicious_test_modification,
    has_unsafe_windows_path_syntax, is_forbidden_shell_wrapper, is_windows_batch_program,
    output_indicates_zero_tests, strip_ansi_escapes, validate_windows_batch_invocation,
};
use arlog::core::ports::{CommandPort, LedgerStore, ProofRunner};
use arlog::core::services::{AuditContext, AuditDigestRequest, CommandService, build_audit_digest};
use arlog::error::ArlogError;
use tempfile::TempDir;
use zeroize::Zeroizing;

// ---------------------------------------------------------------------------
// O1: Windows PATH resolution order & CWD/workspace anti-planting
// ---------------------------------------------------------------------------

#[test]
fn o1_windows_path_resolution_order_and_anti_planting() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("workspace");
    let dir_a = tmp.path().join("ext_a");
    let dir_b = tmp.path().join("ext_b");
    fs::create_dir_all(&ws).expect("ws");
    fs::create_dir_all(&dir_a).expect("dir_a");
    fs::create_dir_all(&dir_b).expect("dir_b");

    // Plant malicious npm.cmd & npm.exe inside workspace root
    fs::write(ws.join("npm.cmd"), "@echo evil").expect("write ws npm.cmd");
    fs::write(ws.join("npm.exe"), "evil").expect("write ws npm.exe");

    // Legitimate external tools
    fs::write(dir_a.join("npm.cmd"), "@echo ok").expect("write dir_a npm.cmd");
    fs::write(dir_b.join("npm.exe"), "ok").expect("write dir_b npm.exe");

    let expected_exec =
        |p: PathBuf| normalize_windows_exec_path(&fs::canonicalize(&p).unwrap(), "test").unwrap();

    // Relative "." and workspace_root are skipped; resolves to dir_a/npm.cmd
    let resolved = resolve_windows_program_in_paths(
        "npm",
        &[PathBuf::from("."), ws.clone(), dir_a.clone()],
        &ws,
        "npm test",
    )
    .expect("resolve dir_a/npm.cmd");
    assert_eq!(resolved, expected_exec(dir_a.join("npm.cmd")));

    // .exe beats .cmd when in an earlier or same directory
    let resolved_exe = resolve_windows_program_in_paths(
        "npm",
        &[ws.clone(), dir_b.clone(), dir_a.clone()],
        &ws,
        "npm test",
    )
    .expect("resolve dir_b/npm.exe");
    assert_eq!(resolved_exe, expected_exec(dir_b.join("npm.exe")));

    // Same directory: .exe beats .cmd beats .bat
    let same = tmp.path().join("same");
    fs::create_dir_all(&same).expect("same");
    fs::write(same.join("tool.bat"), "@echo bat").expect("bat");
    fs::write(same.join("tool.cmd"), "@echo cmd").expect("cmd");
    assert_eq!(
        resolve_windows_program_in_paths("tool", std::slice::from_ref(&same), &ws, "tool")
            .expect("cmd beats bat"),
        expected_exec(same.join("tool.cmd"))
    );
    fs::write(same.join("tool.exe"), "exe").expect("exe");
    assert_eq!(
        resolve_windows_program_in_paths("tool", std::slice::from_ref(&same), &ws, "tool")
            .expect("exe beats cmd"),
        expected_exec(same.join("tool.exe"))
    );

    // Workspace-only PATH fails closed
    let err = resolve_windows_program_in_paths("npm", std::slice::from_ref(&ws), &ws, "npm test")
        .expect_err("workspace-only must fail");
    assert!(matches!(err, ArlogError::ProofExecutionFailed { .. }));

    // Bounded to MAX_WINDOWS_PATH_ENTRIES: entry at index 256 is not scanned
    let mut many_dirs: Vec<PathBuf> = (0..MAX_WINDOWS_PATH_ENTRIES)
        .map(|i| tmp.path().join(format!("empty_{i}")))
        .collect();
    many_dirs.push(dir_a.clone());
    let capped_err = resolve_windows_program_in_paths("npm", &many_dirs, &ws, "npm test")
        .expect_err("must stop after MAX_WINDOWS_PATH_ENTRIES");
    assert!(matches!(
        capped_err,
        ArlogError::ProofExecutionFailed { .. }
    ));
}

#[cfg(unix)]
#[test]
fn o1_windows_path_resolution_blocks_symlink_into_workspace_and_shell_wrappers() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("workspace");
    let ext = tmp.path().join("ext");
    fs::create_dir_all(&ws).expect("ws");
    fs::create_dir_all(&ext).expect("ext");

    let planted = ws.join("planted.cmd");
    fs::write(&planted, "@echo planted").expect("planted");
    symlink(&planted, ext.join("npm.cmd")).expect("symlink into ws");

    let err = resolve_windows_program_in_paths("npm", std::slice::from_ref(&ext), &ws, "npm test")
        .expect_err("symlink into workspace must be rejected");
    assert!(matches!(err, ArlogError::ProofExecutionFailed { .. }));

    // Forbidden shell wrapper even as .cmd/.bat must never resolve
    fs::write(ext.join("cmd.cmd"), "@echo shell").expect("cmd.cmd");
    let shell_err =
        resolve_windows_program_in_paths("cmd", std::slice::from_ref(&ext), &ws, "cmd /c dir")
            .expect_err("cmd.cmd must be rejected");
    assert!(matches!(shell_err, ArlogError::ProofExecutionFailed { .. }));
}

// ---------------------------------------------------------------------------
// O2: .cmd/.bat metacharacter fail-closed validation
// ---------------------------------------------------------------------------

#[test]
fn o2_windows_batch_metacharacter_rejection() {
    assert!(is_windows_batch_program(
        "C:\\Program Files\\nodejs\\npm.cmd"
    ));
    assert!(is_windows_batch_program("tool.BAT"));
    assert!(!is_windows_batch_program("cargo.exe"));
    assert!(!is_windows_batch_program("npm"));

    // Clean Program Files path + clean args pass
    validate_windows_batch_invocation(
        "C:\\Program Files\\nodejs\\npm.cmd",
        &["test", "--", "packages/core"],
        "npm test -- packages/core",
    )
    .expect("clean npm.cmd invocation must pass");

    // Every forbidden cmd.exe metacharacter in args fails closed
    let forbidden_samples = [
        "a&b",
        "a|b",
        "a^b",
        "%OS%",
        "!VAR!",
        "a<b",
        "a>b",
        "\"quoted\"",
        "line\rbreak",
        "line\nbreak",
        "nul\0byte",
        "back`tick",
        "semi;colon",
        "(group)",
        "close)paren",
    ];
    for bad in forbidden_samples {
        assert!(contains_cmd_metachar(bad), "expected metachar in {bad:?}");
        let res = validate_windows_batch_invocation(
            "C:\\Program Files\\nodejs\\npm.cmd",
            &["test", bad],
            "npm test <bad>",
        );
        assert!(
            matches!(res, Err(ArlogError::ProofExecutionFailed { .. })),
            "expected ProofExecutionFailed for arg {bad:?}, got {res:?}"
        );
    }

    // Forbidden metacharacter in resolved path also fails closed
    assert!(matches!(
        validate_windows_batch_invocation("C:\\evil&dir\\npm.cmd", &["test"], "npm test"),
        Err(ArlogError::ProofExecutionFailed { .. })
    ));

    // Forbidden shell wrapper .cmd fails closed
    assert!(matches!(
        validate_windows_batch_invocation("C:\\tools\\powershell.cmd", &["-v"], "powershell -v"),
        Err(ArlogError::ProofExecutionFailed { .. })
    ));

    // Native .exe is unaffected by batch metacharacter checks
    validate_windows_batch_invocation(
        "C:\\Users\\dev\\.cargo\\bin\\cargo.exe",
        &["test", "--", "a&b"],
        "cargo test -- a&b",
    )
    .expect("native .exe must not be blocked by batch check");
}

// ---------------------------------------------------------------------------
// O3: Expanded Windows safe env baseline & NO_COLOR=1 injection
// ---------------------------------------------------------------------------

#[test]
fn o3_windows_safe_env_baseline_and_no_color_injection() {
    for expected in [
        "USERPROFILE",
        "SYSTEMROOT",
        "PATHEXT",
        "APPDATA",
        "LOCALAPPDATA",
        "SystemDrive",
    ] {
        assert!(
            WINDOWS_SAFE_ENV_BASELINE.contains(&expected),
            "missing {expected} in WINDOWS_SAFE_ENV_BASELINE"
        );
    }

    let policy = ProofEnvPolicy::default();
    let host = vec![
        ("PATH".to_owned(), "C:\\nodejs".to_owned()),
        (
            "APPDATA".to_owned(),
            "C:\\Users\\dev\\AppData\\Roaming".to_owned(),
        ),
        (
            "LOCALAPPDATA".to_owned(),
            "C:\\Users\\dev\\AppData\\Local".to_owned(),
        ),
        ("PATHEXT".to_owned(), ".COM;.EXE;.BAT;.CMD".to_owned()),
        ("SystemDrive".to_owned(), "C:".to_owned()),
        ("USERPROFILE".to_owned(), "C:\\Users\\dev".to_owned()),
        ("SYSTEMROOT".to_owned(), "C:\\Windows".to_owned()),
        ("SECRET_TOKEN".to_owned(), "do-not-pass".to_owned()),
    ];

    let resolved = policy.resolve_allowed_env_for_proof(host.clone(), true);
    let map: BTreeMap<String, String> = resolved.pairs.into_iter().collect();
    assert_eq!(
        map.get("APPDATA").map(String::as_str),
        Some("C:\\Users\\dev\\AppData\\Roaming")
    );
    assert_eq!(
        map.get("LOCALAPPDATA").map(String::as_str),
        Some("C:\\Users\\dev\\AppData\\Local")
    );
    assert_eq!(
        map.get("PATHEXT").map(String::as_str),
        Some(".COM;.EXE;.BAT;.CMD")
    );
    assert_eq!(map.get("SystemDrive").map(String::as_str), Some("C:"));
    assert_eq!(map.get("NO_COLOR").map(String::as_str), Some("1"));
    assert!(!map.contains_key("SECRET_TOKEN"));
    assert!(resolved.passed_keys.contains(&"NO_COLOR".to_owned()));

    // Host NO_COLOR value is preserved if already set
    let mut host_with_nc = host.clone();
    host_with_nc.push(("NO_COLOR".to_owned(), "0".to_owned()));
    let preserved = policy.resolve_allowed_env_for_proof(host_with_nc, true);
    let preserved_map: BTreeMap<String, String> = preserved.pairs.into_iter().collect();
    assert_eq!(preserved_map.get("NO_COLOR").map(String::as_str), Some("0"));

    // extra_deny blocking NO_COLOR suppresses injection
    let denied_policy = ProofEnvPolicy {
        mode: ProofEnvMode::Scrub,
        passthrough: vec![],
        extra_deny: vec!["NO_COLOR".to_owned()],
    };
    let denied = denied_policy.resolve_allowed_env_for_proof(host.clone(), true);
    assert!(
        !denied
            .pairs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("NO_COLOR"))
    );
    assert!(
        !denied
            .passed_keys
            .iter()
            .any(|k| k.eq_ignore_ascii_case("NO_COLOR"))
    );

    // Inherit mode does NOT inject NO_COLOR
    let inherit = ProofEnvPolicy {
        mode: ProofEnvMode::Inherit,
        passthrough: vec![],
        extra_deny: vec![],
    };
    let inherited = inherit.resolve_allowed_env_for_proof(host, true);
    assert!(
        !inherited
            .pairs
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("NO_COLOR"))
    );
}

// ---------------------------------------------------------------------------
// O4: Windows APPDATA vs HOME precedence & fail-closed legacy detection
// ---------------------------------------------------------------------------

#[test]
fn o4_windows_appdata_precedence_and_legacy_home_fail_closed() {
    let env_both = |k: &str| match k {
        "APPDATA" => Some("/fake/appdata".to_owned()),
        "HOME" => Some("/fake/home".to_owned()),
        _ => None,
    };

    // Windows: APPDATA wins, HOME/.config returned as legacy
    let (win_primary, win_legacy) =
        resolve_user_config_dir_with_legacy("ARLOG_POLICY_DIR", "policies", env_both, true)
            .expect("win resolve");
    assert_eq!(win_primary, PathBuf::from("/fake/appdata/arlog/policies"));
    assert_eq!(
        win_legacy,
        Some(PathBuf::from("/fake/home/.config/arlog/policies"))
    );

    // Unix: HOME wins, no legacy
    let (unix_primary, unix_legacy) =
        resolve_user_config_dir_with_legacy("ARLOG_POLICY_DIR", "policies", env_both, false)
            .expect("unix resolve");
    assert_eq!(
        unix_primary,
        PathBuf::from("/fake/home/.config/arlog/policies")
    );
    assert_eq!(unix_legacy, None);

    // Explicit override beats everything on Windows
    let env_override = |k: &str| match k {
        "ARLOG_POLICY_DIR" => Some("/explicit/dir".to_owned()),
        "APPDATA" => Some("/fake/appdata".to_owned()),
        "HOME" => Some("/fake/home".to_owned()),
        _ => None,
    };
    let (exp_primary, exp_legacy) =
        resolve_user_config_dir_with_legacy("ARLOG_POLICY_DIR", "policies", env_override, true)
            .expect("override resolve");
    assert_eq!(exp_primary, PathBuf::from("/explicit/dir"));
    assert_eq!(exp_legacy, None);

    // Legacy seal present while primary missing -> InvalidSeal (fail-closed) naming both paths
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let primary_policies = tmp.path().join("appdata").join("arlog").join("policies");
    let legacy_policies = tmp
        .path()
        .join("home")
        .join(".config")
        .join("arlog")
        .join("policies");
    fs::create_dir_all(&ws).expect("ws");
    fs::create_dir_all(&legacy_policies).expect("legacy");
    let raw_cfg = b"{\"schema_version\":1}";

    // Write a seal into legacy_policies by computing the workspace key
    let (_, key) =
        arlog::adapters::outbound::policy_seal::compute_workspace_policy_key(&ws).expect("ws key");
    let legacy_seal = legacy_policies.join(format!("{key}.json"));
    fs::write(&legacy_seal, b"{\"format_version\":1}").expect("write legacy seal");

    let expected_legacy_seal = fs::canonicalize(&legacy_seal).expect("canon legacy seal");
    let expected_primary_policies = fs::canonicalize(tmp.path())
        .expect("canon tmp")
        .join("appdata")
        .join("arlog")
        .join("policies");

    let info = verify_workspace_policy_seal_with_dirs(
        &ws,
        raw_cfg,
        &primary_policies,
        Some(&legacy_policies),
    );
    match info.status {
        PolicySealStatus::InvalidSeal { reason } => {
            assert!(
                reason.contains("legacy Windows policy seal"),
                "got: {reason}"
            );
            assert!(
                reason.contains(&expected_legacy_seal.display().to_string()),
                "got: {reason}"
            );
            assert!(
                reason.contains(&expected_primary_policies.display().to_string()),
                "got: {reason}"
            );
        }
        other => panic!("expected InvalidSeal on legacy seal presence, got {other:?}"),
    }

    // Neither primary nor legacy -> Unsealed
    fs::remove_file(&legacy_seal).expect("rm legacy seal");
    let unsealed = verify_workspace_policy_seal_with_dirs(
        &ws,
        raw_cfg,
        &primary_policies,
        Some(&legacy_policies),
    );
    assert!(matches!(unsealed.status, PolicySealStatus::Unsealed));

    // Legacy keystore device.json present while primary missing -> KeystoreSecurityViolation naming both paths
    let primary_ks = tmp.path().join("appdata").join("arlog").join("keystore");
    let legacy_ks = tmp
        .path()
        .join("home")
        .join(".config")
        .join("arlog")
        .join("keystore");
    fs::create_dir_all(&legacy_ks).expect("legacy_ks");
    let legacy_dev = legacy_ks.join("device.json");
    fs::write(&legacy_dev, b"{}").expect("legacy device.json");

    let ks = FileKeystore::open_for_workspace(primary_ks.clone(), &ws)
        .expect("open ks")
        .with_legacy_root(Some(legacy_ks));
    let ks_err = ks
        .load_device_signer()
        .expect_err("must fail closed on legacy device.json");
    match ks_err {
        ArlogError::KeystoreSecurityViolation { reason } => {
            assert!(reason.contains("legacy Windows keystore"), "got: {reason}");
            assert!(
                reason.contains(&legacy_dev.display().to_string()),
                "got: {reason}"
            );
        }
        other => panic!("expected KeystoreSecurityViolation, got {other:?}"),
    }
    let _ = write_workspace_policy_seal;
}

// ---------------------------------------------------------------------------
// O5 & O6: ANSI stripping, ANSI-split secret redaction, raw blake3, Vitest zero-test
// ---------------------------------------------------------------------------

#[test]
fn o5_ansi_stripping_and_ansi_split_secret_redaction_in_verifier() {
    // Pure unit checks including Thai UTF-8, OSC hyperlinks, C1 CSI, unterminated escapes
    let tricky = "\x1b[32mผ่าน\x1b[0m \x1b]8;;https://example.com\x07link\x1b]8;;\x07 \u{009B}31mRED\x1b[unterminated";
    let clean = strip_ansi_escapes(tricky);
    assert!(!clean.contains('\x1b'));
    assert!(!clean.contains('\u{009B}'));
    assert!(clean.contains("ผ่าน"));
    assert!(clean.contains("link"));
    assert!(clean.contains("RED"));

    // Unterminated OSC never panics
    let unterminated_osc = "before\x1b]0;no-terminator";
    assert_eq!(strip_ansi_escapes(unterminated_osc), "before");

    // End-to-end OsProofVerifier test on Unix (prints ANSI-colored output + ANSI-split GitHub token)
    #[cfg(unix)]
    {
        let tmp = TempDir::new().expect("tempdir");
        let allowlist = vec![AllowlistRule {
            program: "printf".to_owned(),
            allowed_arg_prefixes: vec!["%b".to_owned()],
            timeout_secs: Some(10),
        }];
        let verifier = OsProofVerifier::new(
            tmp.path(),
            allowlist,
            RegexRedactor::new(&[]).expect("redactor"),
        )
        .expect("verifier");

        let payload = "\\033[32mPASS\\033[0m \\033]8;;https://x\\007link\\033]8;;\\007 ghp_\\033[31mABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\\033[0m\\n";
        let res = verifier
            .execute_proof("printf", &["%b", payload], 10, 4096)
            .expect("execute printf");
        assert_eq!(res.exit_code, 0);
        assert!(
            !res.output_snippet.contains('\x1b'),
            "ANSI leaked: {:?}",
            res.output_snippet
        );
        assert!(res.output_snippet.contains("PASS"));
        assert!(res.output_snippet.contains("link"));
        assert!(
            !res.output_snippet
                .contains("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
            "ANSI-split secret was not redacted: {:?}",
            res.output_snippet
        );
        assert!(res.output_snippet.contains("[REDACTED:"));
        // NO_COLOR=1 was injected in scrubbed env
        assert!(res.env_passed_keys.contains(&"NO_COLOR".to_owned()));
    }
}

#[test]
fn o6_vitest_colored_zero_tests_detected() {
    assert!(output_indicates_zero_tests(
        "\x1b[33mNo test files found\x1b[39m, exiting with code 0"
    ));
    assert!(output_indicates_zero_tests(
        "\x1b[1m\x1b[31mNo tests found\x1b[0m"
    ));
    assert!(!output_indicates_zero_tests(
        "\x1b[32m Test Files  19 passed (19)\n      Tests  672 passed (672)\x1b[39m"
    ));
}

// ---------------------------------------------------------------------------
// O7: Narrowed TEST_SUITE_MODIFIED heuristic
// ---------------------------------------------------------------------------

#[test]
fn o7_narrowed_test_suite_modified_heuristic() {
    // Mixed net-additive diff touching test files -> NOT flagged (fixes westride-learn false positive)
    let mixed = vec![
        "packages/core/src/commerce/rules.ts".to_owned(),
        "packages/core/src/commerce/rules.test.ts".to_owned(),
    ];
    assert_eq!(
        find_suspicious_test_modification("packages/core/src/commerce/rules.ts", &mixed, 110, 25),
        None
    );

    // Mixed net-shrinking diff touching test files -> FLAGGED
    assert_eq!(
        find_suspicious_test_modification("packages/core/src/commerce/rules.ts", &mixed, 5, 20),
        Some("packages/core/src/commerce/rules.test.ts")
    );

    // Test-only diff with deletions even when net-additive -> FLAGGED
    let test_only = vec!["packages/core/src/commerce/rules.test.ts".to_owned()];
    assert_eq!(
        find_suspicious_test_modification(
            "packages/core/src/commerce/rules.test.ts",
            &test_only,
            10,
            2
        ),
        Some("packages/core/src/commerce/rules.test.ts")
    );

    // Test-only diff with zero removals -> NOT flagged
    assert_eq!(
        find_suspicious_test_modification(
            "packages/core/src/commerce/rules.test.ts",
            &test_only,
            40,
            0
        ),
        None
    );

    // Runner manifest edit -> ALWAYS flagged even with removed == 0
    let manifest = vec!["src/app.ts".to_owned(), "vitest.config.ts".to_owned()];
    assert_eq!(
        find_suspicious_test_modification("src/app.ts", &manifest, 50, 0),
        Some("vitest.config.ts")
    );
}

// ---------------------------------------------------------------------------
// O8: Non-blocking INFORM excluded from pending_gates
// ---------------------------------------------------------------------------

type TestStore = FileStore<Blake3Hasher, SystemClock>;
type TestCmd = CommandService<
    TestStore,
    SystemClock,
    RegexRedactor,
    Blake3Hasher,
    OsProofVerifier<RegexRedactor>,
>;

fn setup_workspace(ws: &Path) -> (TestStore, TestCmd) {
    let store = FileStore::new(ws, Blake3Hasher, SystemClock::default());
    store.init().expect("init");
    let reader = FileStore::new(ws, Blake3Hasher, SystemClock::default());
    let verifier =
        OsProofVerifier::new(ws, vec![], RegexRedactor::new(&[]).expect("r")).expect("verifier");
    let cmd = CommandService::new(
        store,
        SystemClock::default(),
        RegexRedactor::new(&[]).expect("r"),
        Blake3Hasher,
        verifier,
    );
    (reader, cmd)
}

#[test]
fn o8_non_blocking_inform_not_in_pending_gates_while_other_intents_remain_gated() {
    let tmp = TempDir::new().expect("tempdir");
    let (store, cmd) = setup_workspace(tmp.path());

    // 1. Non-blocking INFORM persists as event but does NOT enter pending_gates
    let ev_inform = cmd
        .request_human(
            "main",
            "agent-1",
            HumanRequestInput {
                request_id: "win-npm-proof".to_owned(),
                task: "spec-01".to_owned(),
                intent: A2HIntent::Inform,
                question: Zeroizing::new("FYI: npm.cmd needed on Windows".to_owned()),
                options: vec![],
                blocking: false,
            },
        )
        .expect("non-blocking inform");
    assert_eq!(ev_inform.seq, 1);

    let state_after_inform = store.load_state("main").expect("state");
    assert!(
        state_after_inform.pending_gates.is_empty(),
        "non-blocking INFORM must not pollute pending_gates: {:?}",
        state_after_inform.pending_gates
    );

    // Audit digest also sees zero pending_gates and zero false TEST_SUITE_MODIFIED on net-additive mixed diff
    cmd.append_event(
        "main",
        "agent-1",
        AuthorityTier::AgentRecorded,
        EventDetail::FileDiff {
            task: Some("spec-01".to_owned()),
            path: "src/a.ts".to_owned(),
            paths: vec!["src/a.ts".to_owned(), "src/a.test.ts".to_owned()],
            added: 110,
            removed: 25,
            summary: "Added feature and tests".to_owned(),
        },
    )
    .expect("file_diff");

    let events = store.read_all("main").expect("events");
    let state_now = store.load_state("main").expect("state");
    let digest = build_audit_digest(
        &state_now,
        &events,
        &Blake3Hasher,
        &AuditContext::minimal(),
        &AuditDigestRequest::default(),
    )
    .expect("audit digest");
    assert!(
        !digest.serialized_json.contains("TEST_SUITE_MODIFIED"),
        "unexpected flag: {}",
        digest.serialized_json
    );
    assert!(
        !digest.serialized_json.contains("PENDING_HUMAN_GATE"),
        "unexpected gate flag: {}",
        digest.serialized_json
    );

    // 2. Non-blocking COLLECT and blocking AUTHORIZE still enter pending_gates
    cmd.request_human(
        "main",
        "agent-1",
        HumanRequestInput {
            request_id: "collect-1".to_owned(),
            task: "spec-01".to_owned(),
            intent: A2HIntent::Collect,
            question: Zeroizing::new("Pick option?".to_owned()),
            options: vec![Zeroizing::new("A".to_owned())],
            blocking: false,
        },
    )
    .expect("collect");
    cmd.request_human(
        "main",
        "agent-1",
        HumanRequestInput {
            request_id: "auth-1".to_owned(),
            task: "spec-01".to_owned(),
            intent: A2HIntent::Authorize,
            question: Zeroizing::new("Approve deploy?".to_owned()),
            options: vec![Zeroizing::new("Yes".to_owned())],
            blocking: true,
        },
    )
    .expect("authorize");

    let final_state = store.load_state("main").expect("final state");
    assert!(final_state.pending_gates.contains_key("collect-1"));
    assert!(final_state.pending_gates.contains_key("auth-1"));
    assert!(!final_state.pending_gates.contains_key("win-npm-proof"));
}

// ---------------------------------------------------------------------------
// Red-Team Remediation Regression Tests (CRITICAL-1, HIGH-2, HIGH-3, MED-1..3)
// ---------------------------------------------------------------------------

#[test]
fn rt_critical1_windows_verbatim_prefix_stripped_and_unc_rejected() {
    let stripped = normalize_windows_exec_path(
        Path::new(r"\\?\C:\Program Files\nodejs\npm.cmd"),
        "npm test",
    )
    .expect("strip local drive verbatim prefix");
    assert_eq!(stripped, PathBuf::from(r"C:\Program Files\nodejs\npm.cmd"));

    assert!(matches!(
        normalize_windows_exec_path(Path::new(r"\\?\UNC\evil\share\npm.cmd"), "npm test"),
        Err(ArlogError::ProofExecutionFailed { .. })
    ));
    assert!(matches!(
        normalize_windows_exec_path(Path::new(r"\\evil\share\npm.cmd"), "npm test"),
        Err(ArlogError::ProofExecutionFailed { .. })
    ));
}

#[test]
fn rt_high2_windows_trailing_dot_ads_drive_relative_and_com_rejected() {
    for bad_prog in [
        "npm.cmd.",
        "cmd.exe.",
        "C:cmd.exe",
        "C:npm",
        "cmd.exe::$DATA",
        "npm.cmd:stream",
        r"\\server\share\npm.cmd",
    ] {
        assert!(
            has_unsafe_windows_path_syntax(bad_prog),
            "expected unsafe syntax for {bad_prog:?}"
        );
        let cfg = Config {
            allowlist: vec![AllowlistRule {
                program: bad_prog.to_owned(),
                allowed_arg_prefixes: vec!["test".to_owned()],
                timeout_secs: Some(30),
            }],
            ..Config::default()
        };
        assert!(
            cfg.validate().is_err(),
            "allowlist must reject unsafe program {bad_prog:?}"
        );
    }

    assert!(is_forbidden_shell_wrapper("cmd.exe."));
    assert!(is_forbidden_shell_wrapper("C:cmd.exe"));
    assert!(is_forbidden_shell_wrapper("cmd.com"));
    assert!(is_forbidden_shell_wrapper("powershell.pif"));
    assert!(is_windows_batch_program("npm.cmd."));
    assert!(is_windows_batch_program("npm.cmd::$DATA"));

    assert!(matches!(
        validate_windows_batch_invocation(r"C:\nodejs\npm.cmd.", &["test", "a&calc"], "npm"),
        Err(ArlogError::ProofExecutionFailed { .. })
    ));
}

#[test]
fn rt_high3_and_med1_windows_userprofile_legacy_and_load_or_create_and_sync_remotes() {
    // PowerShell/CMD: APPDATA + USERPROFILE set, HOME unset -> legacy still resolves
    let ps_env = |k: &str| match k {
        "APPDATA" => Some(r"C:\Users\alice\AppData\Roaming".to_owned()),
        "USERPROFILE" => Some(r"C:\Users\alice".to_owned()),
        _ => None,
    };
    let (primary, legacy) =
        resolve_user_config_dir_with_legacy("ARLOG_POLICY_DIR", "policies", ps_env, true)
            .expect("ps resolve");
    assert_eq!(
        primary,
        PathBuf::from(r"C:\Users\alice\AppData\Roaming")
            .join("arlog")
            .join("policies")
    );
    assert_eq!(
        legacy,
        Some(
            PathBuf::from(r"C:\Users\alice")
                .join(".config")
                .join("arlog")
                .join("policies")
        )
    );

    // MED-1: load_or_create_device fails closed instead of splitting identity when legacy device.json exists
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let primary_ks = tmp.path().join("appdata/arlog/keystore");
    let legacy_ks = tmp.path().join("userprofile/.config/arlog/keystore");
    fs::create_dir_all(&ws).expect("ws");
    fs::create_dir_all(&legacy_ks).expect("legacy_ks");
    fs::write(legacy_ks.join("device.json"), b"{}").expect("legacy device.json");

    let ks = FileKeystore::open_for_workspace(primary_ks.clone(), &ws)
        .expect("open ks")
        .with_legacy_root(Some(legacy_ks.clone()));
    assert!(matches!(
        ks.load_or_create_device(Some("dev-box")),
        Err(ArlogError::KeystoreSecurityViolation { .. })
    ));
    assert!(
        !primary_ks.join("device.json").exists(),
        "must not silently create a new primary device.json when legacy exists"
    );

    // MED-1: SyncRemoteStore::load fails closed when legacy sync_remotes.json exists
    fs::write(legacy_ks.join("sync_remotes.json"), b"{}").expect("legacy sync_remotes");
    let sync_store = SyncRemoteStore::open(&primary_ks, Some(&ws))
        .expect("open sync store")
        .with_legacy_root(Some(legacy_ks));
    assert!(matches!(
        sync_store.load(),
        Err(ArlogError::SyncRemoteConfigInvalid { .. })
    ));
}

#[test]
fn rt_med2_proof_sandbox_cmd_wrapper_rejects_metacharacters() {
    let tmp = TempDir::new().expect("tempdir");
    let allowlist = vec![AllowlistRule {
        program: "cargo".to_owned(),
        allowed_arg_prefixes: vec!["test".to_owned()],
        timeout_secs: Some(10),
    }];
    let verifier = OsProofVerifier::new(
        tmp.path(),
        allowlist,
        RegexRedactor::new(&[]).expect("redactor"),
    )
    .expect("verifier")
    .with_proof_sandbox(Some(ProofSandboxConfig {
        program: "/tmp/sandbox.cmd".to_owned(),
        args: vec!["--".to_owned()],
    }))
    .expect("sandbox");

    let err = verifier
        .execute_proof("cargo", &["test", "--", "a&calc.exe"], 10, 4096)
        .expect_err("batch sandbox wrapper must reject metacharacters in proof args");
    assert!(matches!(err, ArlogError::ProofExecutionFailed { .. }));
}

#[test]
fn rt_med3_find_suspicious_test_modification_whitespace_and_comma_paths() {
    assert_eq!(
        find_suspicious_test_modification("package.json ", &[], 10, 0),
        Some("package.json")
    );
    assert_eq!(
        find_suspicious_test_modification("vitest.config.ts, src/app.ts", &[], 50, 0),
        Some("vitest.config.ts")
    );
    assert_eq!(
        find_suspicious_test_modification("src/a.test.ts, src/app.ts", &[], 5, 20),
        Some("src/a.test.ts")
    );
    assert_eq!(
        find_suspicious_test_modification("src/a.test.ts, src/app.ts", &[], 110, 25),
        None
    );
    assert_eq!(
        find_suspicious_test_modification("src/foo_test.rs ", &[], 10, 2),
        Some("src/foo_test.rs")
    );
}

#[test]
fn rt_strip_ansi_escapes_idempotence_and_no_esc_invariant() {
    let corpus = [
        "",
        "plain ASCII 123",
        "\x1b",
        "\x1b[",
        "\x1b[38;2;255;0;128mRGB\x1b[0m",
        "\x1b]0;title\x07body\x1b]8;;https://ex\x1b\\link\x1b]8;;\u{009C}",
        "\x1bP1$r\x1b\\after-dcs",
        "\u{009B}31mC1-CSI\u{009D}C1-OSC\x07\u{0090}C1-DCS\u{009C}ok",
        "ภาษาไทย \x1b[1mทดสอบ\x1b[0m 🚀 \x1b(B",
    ];
    for sample in corpus {
        let once = strip_ansi_escapes(sample);
        let twice = strip_ansi_escapes(&once);
        assert_eq!(once, twice, "not idempotent for {sample:?}");
        assert!(once.len() <= sample.len());
        assert!(!once.contains('\x1b'), "ESC remained in {once:?}");
    }
}
