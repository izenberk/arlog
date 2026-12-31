use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use arlog::ArlogError;
use arlog::adapters::outbound::verifier::{
    MAX_PROOF_ARG_BYTES, MAX_PROOF_ARGS, MAX_PROOF_TOTAL_ARGV_BYTES, MIN_PROOF_OUTPUT_BYTES,
    SAFE_ENV_ALLOWLIST,
};
use arlog::adapters::outbound::{OsProofVerifier, RegexRedactor};
use arlog::core::domain::{
    AllowlistRule, MAX_PROOF_OUTPUT_BYTES, MAX_PROOF_TIMEOUT_SECS, WINDOWS_SAFE_ENV_BASELINE,
};
use arlog::core::ports::ProofRunner;
use tempfile::TempDir;

fn builtin_redactor() -> RegexRedactor {
    RegexRedactor::new(&[]).expect("builtin regex redactor compiles")
}

fn current_exe_str() -> String {
    std::env::current_exe()
        .expect("current test executable path")
        .to_string_lossy()
        .into_owned()
}

fn rule_for_helper(helper_name: &str, timeout_secs: Option<u64>) -> AllowlistRule {
    AllowlistRule {
        program: current_exe_str(),
        allowed_arg_prefixes: vec![format!("--exact {helper_name}")],
        timeout_secs,
    }
}

#[cfg(unix)]
fn is_pid_dead_or_zombie(raw_pid: i32) -> bool {
    let Some(pid) = rustix::process::Pid::from_raw(raw_pid) else {
        return true;
    };
    let gone = matches!(
        rustix::process::test_kill_process(pid),
        Err(rustix::io::Errno::SRCH)
    );
    #[cfg(target_os = "linux")]
    if !gone {
        return match fs::read_to_string(format!("/proc/{raw_pid}/status")) {
            Err(_) => true,
            Ok(status) => status.lines().any(|line| {
                line.starts_with("State:") && (line.contains("\tZ") || line.contains("\tX"))
            }),
        };
    }
    gone
}

#[cfg(unix)]
fn wait_until_pid_dead(raw_pid: i32, max_wait: Duration) -> bool {
    let deadline = Instant::now() + max_wait;
    loop {
        if is_pid_dead_or_zombie(raw_pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

// ============================================================================
// Acceptance Oracles O1–O8
// ============================================================================

#[test]
fn o1_fail_closed_construction_and_allowlist_matching() {
    let dir = TempDir::new().expect("tempdir");

    // Non-existent workspace_root rejected
    let missing = dir.path().join("does-not-exist");
    assert!(matches!(
        OsProofVerifier::new(&missing, vec![], builtin_redactor()),
        Err(ArlogError::InvalidInput {
            field: "workspace_root",
            ..
        })
    ));

    // File path (not directory) rejected
    let file_path = dir.path().join("not-a-dir");
    fs::write(&file_path, b"hi").expect("write file");
    assert!(matches!(
        OsProofVerifier::new(&file_path, vec![], builtin_redactor()),
        Err(ArlogError::InvalidInput {
            field: "workspace_root",
            ..
        })
    ));

    // Shell wrapper rejected at construction
    for wrapper in ["sh", "/bin/bash", "env", "xargs"] {
        let res = OsProofVerifier::new(
            dir.path(),
            vec![AllowlistRule {
                program: wrapper.to_owned(),
                allowed_arg_prefixes: vec![],
                timeout_secs: None,
            }],
            builtin_redactor(),
        );
        assert!(
            matches!(
                res,
                Err(ArlogError::InvalidInput {
                    field: "allowlist",
                    ..
                })
            ),
            "wrapper `{wrapper}` must be rejected"
        );
    }

    // Wildcard '*' and whitespace-only prefixes rejected at construction
    for bad_prefix in ["*", "test *", "   "] {
        let res = OsProofVerifier::new(
            dir.path(),
            vec![AllowlistRule {
                program: "cargo".to_owned(),
                allowed_arg_prefixes: vec![bad_prefix.to_owned()],
                timeout_secs: None,
            }],
            builtin_redactor(),
        );
        assert!(
            matches!(
                res,
                Err(ArlogError::InvalidInput {
                    field: "allowlist",
                    ..
                })
            ),
            "bad prefix `{bad_prefix}` must be rejected"
        );
    }

    // Allowlist matching semantics
    let exe = current_exe_str();
    let verifier = OsProofVerifier::new(
        dir.path(),
        vec![
            AllowlistRule {
                program: "echo".to_owned(),
                allowed_arg_prefixes: vec![],
                timeout_secs: None,
            },
            AllowlistRule {
                program: "cargo".to_owned(),
                allowed_arg_prefixes: vec!["test".to_owned(), "clippy --all-targets".to_owned()],
                timeout_secs: None,
            },
            AllowlistRule {
                program: exe.clone(),
                allowed_arg_prefixes: vec!["--exact helper_noop_ok".to_owned()],
                timeout_secs: None,
            },
        ],
        builtin_redactor(),
    )
    .expect("valid verifier");

    // Unknown program denied
    assert!(matches!(
        verifier.execute_proof("pytest", &[], 10, 4096),
        Err(ArlogError::AllowlistDenied { .. })
    ));

    // Literal path spoof denied ("/usr/bin/echo" != "echo")
    assert!(matches!(
        verifier.execute_proof("/usr/bin/echo", &[], 10, 4096),
        Err(ArlogError::AllowlistDenied { .. })
    ));

    // Empty allowed_arg_prefixes denies any arguments
    assert!(matches!(
        verifier.execute_proof("echo", &["hello"], 10, 4096),
        Err(ArlogError::AllowlistDenied { .. })
    ));

    // Prefix smuggling denied ("test" must not match "test-evil")
    assert!(matches!(
        verifier.execute_proof("cargo", &["test-evil"], 10, 4096),
        Err(ArlogError::AllowlistDenied { .. })
    ));

    // Partial multi-token prefix denied ("clippy" alone != "clippy --all-targets")
    assert!(matches!(
        verifier.execute_proof("cargo", &["clippy"], 10, 4096),
        Err(ArlogError::AllowlistDenied { .. })
    ));

    // Zero-arg rule succeeds with zero args
    let zero_arg_res = verifier
        .execute_proof("echo", &[], 10, 4096)
        .expect("zero-arg echo succeeds");
    assert_eq!(zero_arg_res.exit_code, 0);
    assert!(!zero_arg_res.timed_out);

    // Multi-token prefix succeeds with trailing args
    let multi_res = verifier
        .execute_proof(
            &exe,
            &["--exact", "helper_noop_ok", "--ignored", "--nocapture"],
            10,
            4096,
        )
        .expect("multi-token prefix succeeds");
    assert_eq!(multi_res.exit_code, 0);
    assert!(multi_res.output_snippet.contains("NOOP_OK_MARKER"));
}

#[test]
fn o2_input_parameter_bounds_and_missing_binary() {
    let dir = TempDir::new().expect("tempdir");
    let verifier = OsProofVerifier::new(
        dir.path(),
        vec![AllowlistRule {
            program: "arlog-definitely-nonexistent-binary-99999".to_owned(),
            allowed_arg_prefixes: vec![],
            timeout_secs: None,
        }],
        builtin_redactor(),
    )
    .expect("verifier");

    // Timeout bounds
    assert!(matches!(
        verifier.execute_proof("echo", &[], 0, 1024),
        Err(ArlogError::InvalidInput {
            field: "timeout_secs",
            ..
        })
    ));
    assert!(matches!(
        verifier.execute_proof("echo", &[], MAX_PROOF_TIMEOUT_SECS + 1, 1024),
        Err(ArlogError::InvalidInput {
            field: "timeout_secs",
            ..
        })
    ));

    // Output cap bounds
    assert!(matches!(
        verifier.execute_proof("echo", &[], 10, MIN_PROOF_OUTPUT_BYTES - 1),
        Err(ArlogError::InvalidInput {
            field: "max_output_bytes",
            ..
        })
    ));
    assert!(matches!(
        verifier.execute_proof("echo", &[], 10, MAX_PROOF_OUTPUT_BYTES + 1),
        Err(ArlogError::InvalidInput {
            field: "max_output_bytes",
            ..
        })
    ));

    // Invalid program
    assert!(matches!(
        verifier.execute_proof("", &[], 10, 1024),
        Err(ArlogError::InvalidInput {
            field: "program",
            ..
        })
    ));
    assert!(matches!(
        verifier.execute_proof("../bin/echo", &[], 10, 1024),
        Err(ArlogError::InvalidInput {
            field: "program",
            ..
        })
    ));

    // Too many args (> 128)
    let many_args: Vec<&str> = vec!["a"; MAX_PROOF_ARGS + 1];
    assert!(matches!(
        verifier.execute_proof("echo", &many_args, 10, 1024),
        Err(ArlogError::InvalidInput { field: "args", .. })
    ));

    // Single arg too large (> 4096)
    let huge_arg = "x".repeat(MAX_PROOF_ARG_BYTES + 1);
    assert!(matches!(
        verifier.execute_proof("echo", &[huge_arg.as_str()], 10, 1024),
        Err(ArlogError::InvalidInput { field: "args", .. })
    ));

    // Total argv too large (> 32768)
    let chunk_arg = "y".repeat(4_096);
    let nine_chunks: Vec<&str> = vec![chunk_arg.as_str(); (MAX_PROOF_TOTAL_ARGV_BYTES / 4_096) + 1];
    assert!(matches!(
        verifier.execute_proof("echo", &nine_chunks, 10, 1024),
        Err(ArlogError::InvalidInput { field: "args", .. })
    ));

    // NUL byte in arg
    assert!(matches!(
        verifier.execute_proof("echo", &["ok\0evil"], 10, 1024),
        Err(ArlogError::InvalidInput { field: "args", .. })
    ));

    // Missing allowlisted binary -> ProofExecutionFailed
    assert!(matches!(
        verifier.execute_proof("arlog-definitely-nonexistent-binary-99999", &[], 10, 1024),
        Err(ArlogError::ProofExecutionFailed { .. })
    ));
}

#[test]
fn o3_scrubbed_env_pinned_cwd_and_null_stdin() {
    // Confirm parent process has Cargo env vars that are NOT in SAFE_ENV_ALLOWLIST.
    assert!(
        std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
        "test runner must have CARGO_MANIFEST_DIR in parent env"
    );

    let dir = TempDir::new().expect("tempdir");
    let verifier = OsProofVerifier::new(
        dir.path(),
        vec![rule_for_helper("helper_env_cwd_stdin", None)],
        builtin_redactor(),
    )
    .expect("verifier");

    let exe = current_exe_str();
    let res = verifier
        .execute_proof(
            &exe,
            &[
                "--exact",
                "helper_env_cwd_stdin",
                "--ignored",
                "--nocapture",
            ],
            10,
            MAX_PROOF_OUTPUT_BYTES,
        )
        .expect("helper executes cleanly");
    assert_eq!(res.exit_code, 0, "output: {}", res.output_snippet);
    assert!(!res.timed_out);

    let canonical_root = fs::canonicalize(dir.path()).expect("canonical tempdir");
    let reported_cwd = fs::read_to_string(dir.path().join("reported_cwd.txt")).expect("cwd file");
    let reported_cwd_canon =
        fs::canonicalize(Path::new(reported_cwd.trim())).expect("canonical child cwd");
    assert_eq!(reported_cwd_canon, canonical_root);

    let env_keys_raw = fs::read_to_string(dir.path().join("reported_env.txt")).expect("env file");
    let allowed: HashSet<&str> = SAFE_ENV_ALLOWLIST.iter().copied().collect();
    let child_keys: Vec<&str> = env_keys_raw.lines().filter(|l| !l.is_empty()).collect();
    assert!(
        child_keys.iter().any(|k| if cfg!(windows) {
            k.eq_ignore_ascii_case("PATH")
        } else {
            *k == "PATH"
        }),
        "PATH must be forwarded (got: {child_keys:?})"
    );
    assert!(
        !child_keys.contains(&"CARGO_MANIFEST_DIR"),
        "ambient Cargo env must be stripped"
    );
    for key in &child_keys {
        let is_allowed = if cfg!(windows) {
            SAFE_ENV_ALLOWLIST
                .iter()
                .chain(WINDOWS_SAFE_ENV_BASELINE.iter())
                .any(|a| a.eq_ignore_ascii_case(key))
        } else if cfg!(target_os = "macos") && *key == "__CF_USER_TEXT_ENCODING" {
            // CoreFoundation/launchd injects __CF_USER_TEXT_ENCODING into spawned macOS
            // processes even after Command::env_clear().
            true
        } else {
            allowed.contains(key)
        };
        assert!(is_allowed, "unexpected env var `{key}` leaked into child");
    }

    let stdin_bytes = fs::read_to_string(dir.path().join("reported_stdin.txt")).expect("stdin");
    assert_eq!(stdin_bytes.trim(), "0", "stdin must hit immediate EOF");
}

#[test]
fn o4_nonzero_exit_signal_mapping_and_rule_timeout_override() {
    let dir = TempDir::new().expect("tempdir");
    let verifier = OsProofVerifier::new(
        dir.path(),
        vec![
            rule_for_helper("helper_exit_42", None),
            rule_for_helper("helper_sigkill_self", None),
            rule_for_helper("helper_sleep_1300ms", Some(3)),
            rule_for_helper("helper_sleep_10s", Some(1)),
        ],
        builtin_redactor(),
    )
    .expect("verifier");

    let exe = current_exe_str();

    // Non-zero exit code returns Ok(ProofExecutionResult)
    let res_42 = verifier
        .execute_proof(
            &exe,
            &["--exact", "helper_exit_42", "--ignored", "--nocapture"],
            10,
            4096,
        )
        .expect("non-zero exit must be Ok");
    assert_eq!(res_42.exit_code, 42);
    assert!(!res_42.timed_out);
    assert!(res_42.output_snippet.contains("EXIT_42_MARKER"));

    // Unix signal termination -> 128 + SIGKILL (137)
    #[cfg(unix)]
    {
        let res_sig = verifier
            .execute_proof(
                &exe,
                &["--exact", "helper_sigkill_self", "--ignored", "--nocapture"],
                10,
                4096,
            )
            .expect("signal termination must be Ok");
        assert_eq!(res_sig.exit_code, 137);
        assert!(!res_sig.timed_out);
    }

    // Rule timeout (3s) overrides caller timeout (1s) upward so 1.3s sleep succeeds
    let res_up = verifier
        .execute_proof(
            &exe,
            &["--exact", "helper_sleep_1300ms", "--ignored", "--nocapture"],
            1,
            4096,
        )
        .expect("rule timeout override upward");
    assert_eq!(res_up.exit_code, 0);
    assert!(!res_up.timed_out);

    // Rule timeout (1s) overrides caller timeout (60s) downward
    let start = Instant::now();
    let res_down = verifier
        .execute_proof(
            &exe,
            &["--exact", "helper_sleep_10s", "--ignored", "--nocapture"],
            60,
            4096,
        )
        .expect("rule timeout override downward");
    let elapsed = start.elapsed();
    assert!(res_down.timed_out);
    assert_ne!(res_down.exit_code, 0);
    assert!(
        elapsed < Duration::from_secs(5),
        "expected ~1s timeout override, took {elapsed:?}"
    );
}

#[test]
fn o5_timeout_kills_process_group_and_redacts_partial_output() {
    let dir = TempDir::new().expect("tempdir");
    let verifier = OsProofVerifier::new(
        dir.path(),
        vec![
            rule_for_helper("helper_timeout_with_grandchild", None),
            rule_for_helper("helper_sigign_with_grandchild", Some(1)),
        ],
        builtin_redactor(),
    )
    .expect("verifier");

    let exe = current_exe_str();
    let res = verifier
        .execute_proof(
            &exe,
            &[
                "--exact",
                "helper_timeout_with_grandchild",
                "--ignored",
                "--nocapture",
            ],
            1,
            4096,
        )
        .expect("timeout returns structured result");

    assert!(res.timed_out);
    assert_ne!(res.exit_code, 0);
    assert!(res.output_snippet.contains("BEFORE_HANG_DIAGNOSTIC"));
    assert!(res.output_snippet.contains("[REDACTED:GITHUB_TOKEN]"));
    assert!(
        !res.output_snippet
            .contains("ghp_1234567890abcdefghijklmnopqrstuvwxyz")
    );

    #[cfg(unix)]
    {
        let gc_pid: i32 = fs::read_to_string(dir.path().join("timeout_grandchild.pid"))
            .expect("grandchild pid file")
            .trim()
            .parse()
            .expect("valid pid");
        assert!(
            wait_until_pid_dead(gc_pid, Duration::from_secs(2)),
            "grandchild pid {gc_pid} must be terminated on timeout"
        );
    }

    // Also exercise SIGTERM-ignored -> 2s grace -> SIGKILL escalation via native Rust helper
    // (avoids macOS `/usr/bin/python3` xcrun shim cold-startup latency on Intel runners).
    #[cfg(unix)]
    {
        let start = Instant::now();
        let sigign_res = verifier
            .execute_proof(
                &exe,
                &[
                    "--exact",
                    "helper_sigign_with_grandchild",
                    "--ignored",
                    "--nocapture",
                ],
                10,
                4096,
            )
            .expect("sigterm-ignored timeout returns Ok");
        let elapsed = start.elapsed();
        assert!(sigign_res.timed_out);
        assert_ne!(sigign_res.exit_code, 0);
        assert!(
            sigign_res.output_snippet.contains("SIGIGN_DIAG"),
            "output: {}",
            sigign_res.output_snippet
        );
        assert!(
            sigign_res
                .output_snippet
                .contains("[REDACTED:GITHUB_TOKEN]")
        );
        assert!(
            !sigign_res
                .output_snippet
                .contains("ghp_9876543210ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        );
        assert!(
            elapsed >= Duration::from_millis(2_500) && elapsed < Duration::from_secs(8),
            "expected ~1s timeout + 2s grace -> SIGKILL, took {elapsed:?}"
        );
        let gc_pid: i32 = fs::read_to_string(dir.path().join("sigign_gc.pid"))
            .expect("sigign grandchild pid")
            .trim()
            .parse()
            .expect("valid pid");
        assert!(
            wait_until_pid_dead(gc_pid, Duration::from_secs(2)),
            "SIGTERM-ignoring grandchild {gc_pid} must be SIGKILLed"
        );
    }
}

#[test]
fn o6_post_exit_lingering_grandchild_cleanup() {
    let dir = TempDir::new().expect("tempdir");
    let verifier = OsProofVerifier::new(
        dir.path(),
        vec![rule_for_helper("helper_exit_with_grandchild", None)],
        builtin_redactor(),
    )
    .expect("verifier");

    let exe = current_exe_str();
    let start = Instant::now();
    let res = verifier
        .execute_proof(
            &exe,
            &[
                "--exact",
                "helper_exit_with_grandchild",
                "--ignored",
                "--nocapture",
            ],
            10,
            4096,
        )
        .expect("normal exit with leaky grandchild succeeds");
    let elapsed = start.elapsed();

    assert_eq!(res.exit_code, 0);
    assert!(!res.timed_out);
    assert!(res.output_snippet.contains("MAIN_EXITED_OK"));
    assert!(
        elapsed < Duration::from_secs(5),
        "must not hang until 10s timeout; took {elapsed:?}"
    );

    #[cfg(unix)]
    {
        let gc_pid: i32 = fs::read_to_string(dir.path().join("leaky_grandchild.pid"))
            .expect("leaky grandchild pid file")
            .trim()
            .parse()
            .expect("valid pid");
        assert!(
            wait_until_pid_dead(gc_pid, Duration::from_secs(2)),
            "leaky grandchild {gc_pid} must be reaped after 200ms drain"
        );
    }

    #[cfg(windows)]
    if let Ok(raw_pid) = fs::read_to_string(dir.path().join("leaky_grandchild.pid")) {
        let pid = raw_pid.trim();
        if !pid.is_empty() {
            let _ = Command::new("taskkill")
                .args(["/F", "/PID", pid])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

#[test]
fn o7_merged_output_head_tail_split_boundary_redaction_and_expansion_cap() {
    let dir = TempDir::new().expect("tempdir");
    let verifier = OsProofVerifier::new(
        dir.path(),
        vec![
            rule_for_helper("helper_mixed_64k_boundary_secret", None),
            rule_for_helper("helper_redaction_expansion", None),
        ],
        builtin_redactor(),
    )
    .expect("verifier");

    let exe = current_exe_str();
    let res = verifier
        .execute_proof(
            &exe,
            &[
                "--exact",
                "helper_mixed_64k_boundary_secret",
                "--ignored",
                "--nocapture",
            ],
            10,
            MAX_PROOF_OUTPUT_BYTES,
        )
        .expect("64k output executes");

    assert_eq!(res.exit_code, 0);
    assert!(!res.timed_out);
    assert!(res.truncated);
    assert!(res.output_snippet.len() <= MAX_PROOF_OUTPUT_BYTES);
    assert!(res.output_snippet.contains("HEAD_STDOUT_MARKER"));
    assert!(res.output_snippet.contains("HEAD_STDERR_MARKER"));
    assert!(res.output_snippet.contains("TAIL_STDERR_MARKER"));
    assert!(res.output_snippet.contains("TAIL_STDOUT_MARKER"));
    assert!(res.output_snippet.contains("[TRUNCATED "));
    assert!(
        !res.output_snippet
            .contains("ghp_BOUNDARYSECRET0123456789ABCDEFGH")
    );

    // Verify 1:3 head-to-tail ratio around marker
    let marker_pos = res
        .output_snippet
        .find("\n... [TRUNCATED ")
        .expect("truncation marker");
    let marker_end = res.output_snippet[marker_pos + 1..]
        .find('\n')
        .map(|rel| marker_pos + 1 + rel + 1)
        .expect("marker end");
    let head_len = marker_pos;
    let tail_len = res.output_snippet.len() - marker_end;
    assert!(head_len <= 4_200, "head_len={head_len}");
    assert!((11_500..=12_400).contains(&tail_len), "tail_len={tail_len}");

    // Verify no sliced "[REDACTED:" marker exists
    for (idx, _) in res.output_snippet.match_indices("[REDACTED:") {
        let rest = &res.output_snippet[idx..];
        assert!(rest.contains(']'), "sliced redaction marker at {idx}");
    }

    // Redaction expansion overflow staying strictly within caller cap (512 B)
    let exp = verifier
        .execute_proof(
            &exe,
            &[
                "--exact",
                "helper_redaction_expansion",
                "--ignored",
                "--nocapture",
            ],
            10,
            512,
        )
        .expect("expansion output executes");
    assert_eq!(exp.exit_code, 0);
    assert!(exp.truncated);
    assert!(exp.output_snippet.len() <= 512);
    assert!(!exp.output_snippet.contains("u:p@h.io"));
}

#[test]
fn o8_output_flood_termination_and_invalid_utf8_safety() {
    let dir = TempDir::new().expect("tempdir");
    let verifier = OsProofVerifier::new(
        dir.path(),
        vec![
            rule_for_helper("helper_flood_70mb", None),
            rule_for_helper("helper_invalid_utf8", None),
        ],
        builtin_redactor(),
    )
    .expect("verifier");

    let exe = current_exe_str();

    // 70 MiB flood -> ProofExecutionFailed promptly
    let flood_res = verifier.execute_proof(
        &exe,
        &["--exact", "helper_flood_70mb", "--ignored", "--nocapture"],
        30,
        MAX_PROOF_OUTPUT_BYTES,
    );
    assert!(
        matches!(
            flood_res,
            Err(ArlogError::ProofExecutionFailed { ref reason, .. })
                if reason.contains("64 MiB")
        ),
        "expected 64 MiB flood abort, got {flood_res:?}"
    );

    // Invalid UTF-8 bytes decoded lossily into valid UTF-8 snippet
    let utf8_res = verifier
        .execute_proof(
            &exe,
            &["--exact", "helper_invalid_utf8", "--ignored", "--nocapture"],
            10,
            4096,
        )
        .expect("invalid utf8 handled cleanly");
    assert_eq!(utf8_res.exit_code, 0);
    assert!(utf8_res.output_snippet.contains("BIN_START"));
    assert!(utf8_res.output_snippet.contains("BIN_END"));
    assert!(utf8_res.output_snippet.contains('\u{FFFD}'));
}

#[test]
fn rt_high1_waitid_nowait_reaps_cleanly() {
    let dir = TempDir::new().expect("tempdir");
    let verifier = OsProofVerifier::new(
        dir.path(),
        vec![rule_for_helper("helper_noop_ok", None)],
        builtin_redactor(),
    )
    .expect("verifier");

    let exe = current_exe_str();
    for _ in 0..5 {
        let res = verifier
            .execute_proof(
                &exe,
                &["--exact", "helper_noop_ok", "--ignored", "--nocapture"],
                10,
                4096,
            )
            .expect("rapid sequential execution succeeds cleanly");
        assert_eq!(res.exit_code, 0);
        assert!(!res.timed_out);
        assert!(res.output_snippet.contains("NOOP_OK_MARKER"));
    }
}

#[test]
fn rt_high2_error_cmd_redacts_secrets() {
    let dir = TempDir::new().expect("tempdir");
    let verifier = OsProofVerifier::new(
        dir.path(),
        vec![
            AllowlistRule {
                program: "arlog-nonexistent-secret-cmd-999".to_owned(),
                allowed_arg_prefixes: vec!["--token".to_owned()],
                timeout_secs: None,
            },
            rule_for_helper("helper_flood_70mb", None),
        ],
        builtin_redactor(),
    )
    .expect("verifier");

    let secret = "ghp_SECRETLEAKTEST0123456789abcdefghij";

    // AllowlistDenied must redact secrets from `cmd`
    let denied = verifier.execute_proof("curl", &["-H", secret], 10, 4096);
    match denied {
        Err(ArlogError::AllowlistDenied { cmd }) => {
            assert!(!cmd.contains(secret), "raw secret leaked: {cmd}");
            assert!(cmd.contains("[REDACTED:GITHUB_TOKEN]"), "got: {cmd}");
        }
        other => panic!("expected AllowlistDenied, got {other:?}"),
    }

    // ProofExecutionFailed (missing binary) must redact secrets from `cmd`
    let missing = verifier.execute_proof(
        "arlog-nonexistent-secret-cmd-999",
        &["--token", secret],
        10,
        4096,
    );
    match missing {
        Err(ArlogError::ProofExecutionFailed { cmd, .. }) => {
            assert!(!cmd.contains(secret), "raw secret leaked: {cmd}");
            assert!(cmd.contains("[REDACTED:GITHUB_TOKEN]"), "got: {cmd}");
        }
        other => panic!("expected ProofExecutionFailed, got {other:?}"),
    }
}

#[test]
#[cfg(unix)]
fn rt_med2_sigterm_handler_exiting_zero_still_reports_timeout_nonzero() {
    let dir = TempDir::new().expect("tempdir");
    let verifier = OsProofVerifier::new(
        dir.path(),
        vec![rule_for_helper("helper_trap_sigterm_exit_zero", Some(1))],
        builtin_redactor(),
    )
    .expect("verifier");

    let exe = current_exe_str();
    let res = verifier
        .execute_proof(
            &exe,
            &[
                "--exact",
                "helper_trap_sigterm_exit_zero",
                "--ignored",
                "--nocapture",
            ],
            10,
            4096,
        )
        .expect("timeout returns Ok");
    assert!(res.timed_out);
    assert_eq!(
        res.exit_code, 124,
        "child exiting 0 on SIGTERM after timeout must still map to non-zero 124"
    );
    assert!(
        res.output_snippet.contains("TRAPPED_TERM_READY"),
        "output: {}",
        res.output_snippet
    );
}

// ============================================================================
// Ignored Subprocess Helper Entrypoints (invoked via current_exe)
// ============================================================================

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_noop_ok() {
    println!("NOOP_OK_MARKER");
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_env_cwd_stdin() {
    let cwd = std::env::current_dir().expect("cwd");
    fs::write("reported_cwd.txt", cwd.to_string_lossy().as_bytes()).expect("write cwd");

    let mut keys = String::new();
    for (k, _) in std::env::vars() {
        keys.push_str(&k);
        keys.push('\n');
    }
    fs::write("reported_env.txt", keys).expect("write env");

    let mut stdin_buf = Vec::new();
    let n = io::stdin().read_to_end(&mut stdin_buf).expect("read stdin");
    fs::write("reported_stdin.txt", n.to_string()).expect("write stdin");
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_exit_42() {
    println!("EXIT_42_MARKER");
    let _ = io::stdout().flush();
    std::process::exit(42);
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_sigkill_self() {
    #[cfg(unix)]
    {
        let me = rustix::process::getpid();
        if rustix::process::kill_process(me, rustix::process::Signal::KILL).is_ok() {
            // On Darwin/XNU multi-threaded processes (e.g. libtest), kill(getpid(), SIGKILL)
            // may return to the calling thread before asynchronous delivery terminates the
            // process; wait instead of racing into std::process::exit(1).
            loop {
                std::thread::sleep(Duration::from_secs(1));
            }
        }
    }
    std::process::exit(1);
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_sleep_1300ms() {
    std::thread::sleep(Duration::from_millis(1_300));
    println!("SLEPT_1300MS");
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_sleep_10s() {
    std::thread::sleep(Duration::from_secs(10));
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_sleep_60s() {
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_timeout_with_grandchild() {
    let exe = current_exe_str();
    let mut child = Command::new(&exe)
        .args(["--exact", "helper_sleep_60s", "--ignored"])
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn grandchild");
    fs::write("timeout_grandchild.pid", child.id().to_string()).expect("write gc pid");
    println!("BEFORE_HANG_DIAGNOSTIC ghp_1234567890abcdefghijklmnopqrstuvwxyz");
    let _ = io::stdout().flush();
    let _ = child.wait();
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_sigign_leaf() {
    let _ = ctrlc::set_handler(|| {});
    fs::write("sigign_gc.pid", std::process::id().to_string()).expect("write sigign gc pid");
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_sigign_with_grandchild() {
    let _ = ctrlc::set_handler(|| {});
    let exe = current_exe_str();
    let mut child = Command::new(&exe)
        .args(["--exact", "helper_sigign_leaf", "--ignored"])
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn sigign grandchild");
    let ready_deadline = Instant::now() + Duration::from_secs(2);
    while !Path::new("sigign_gc.pid").exists() && Instant::now() < ready_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    println!("SIGIGN_DIAG ghp_9876543210ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    let _ = io::stdout().flush();
    let _ = child.wait();
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_trap_sigterm_exit_zero() {
    let _ = ctrlc::set_handler(|| std::process::exit(0));
    println!("TRAPPED_TERM_READY");
    let _ = io::stdout().flush();
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_exit_with_grandchild() {
    let exe = current_exe_str();
    let child = Command::new(&exe)
        .args(["--exact", "helper_sleep_60s", "--ignored"])
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn leaky grandchild");
    fs::write("leaky_grandchild.pid", child.id().to_string()).expect("write leaky pid");
    println!("MAIN_EXITED_OK");
    let _ = io::stdout().flush();
    std::process::exit(0);
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_mixed_64k_boundary_secret() {
    let mut out = io::stdout();
    let mut err = io::stderr();
    writeln!(out, "HEAD_STDOUT_MARKER").expect("write");
    out.flush().expect("flush");
    writeln!(err, "HEAD_STDERR_MARKER").expect("write");
    err.flush().expect("flush");

    // Pad close to the 4 KB head boundary and place a secret straddling it.
    let pad = vec![b'A'; 3_950];
    out.write_all(&pad).expect("write pad");
    out.write_all(b" ghp_BOUNDARYSECRET0123456789ABCDEFGH ")
        .expect("write secret");
    out.write_all(&vec![b'B'; 48_000]).expect("write middle");
    out.flush().expect("flush");

    writeln!(err, "TAIL_STDERR_MARKER").expect("write");
    err.flush().expect("flush");
    writeln!(out, "TAIL_STDOUT_MARKER").expect("write");
    out.flush().expect("flush");
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_redaction_expansion() {
    let mut out = io::stdout();
    for _ in 0..14 {
        out.write_all(b"https://u:p@h.io ").expect("write");
    }
    out.flush().expect("flush");
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_flood_70mb() {
    let mut out = io::stdout();
    let block = vec![b'Z'; 65_536];
    for _ in 0..1_200 {
        if out.write_all(&block).is_err() {
            break;
        }
    }
    let _ = out.flush();
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_invalid_utf8() {
    let mut out = io::stdout();
    out.write_all(b"BIN_START").expect("write");
    out.write_all(&[0xFF, 0xFE, 0x80, 0xC3, 0x28])
        .expect("write");
    out.write_all(b"BIN_END\n").expect("write");
    out.flush().expect("flush");
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_emit_4k_green() {
    let mut out = io::stdout();
    out.write_all(b"GREEN_HEAD\n").expect("write");
    out.write_all(&vec![b'G'; 4_000]).expect("write");
    out.write_all(b"\nGREEN_TAIL\n").expect("write");
    out.flush().expect("flush");
}

#[test]
#[ignore = "subprocess helper invoked by verifier acceptance tests"]
fn helper_emit_4k_red() {
    let mut out = io::stdout();
    out.write_all(b"RED_HEAD\n").expect("write");
    out.write_all(&vec![b'R'; 4_000]).expect("write");
    out.write_all(b"\nRED_TAIL_STACKTRACE\n").expect("write");
    out.flush().expect("flush");
    std::process::exit(1);
}

/// Slice 13 Oracle O3: Verifier monotonic duration_ms and asymmetric green_output_max_bytes
/// compaction with exact output_bytes + BLAKE3 provenance while preserving full RED traces.
#[test]
fn o3_verifier_duration_and_asymmetric_green_compaction() {
    let dir = TempDir::new().expect("tempdir");
    let exe = current_exe_str();

    // Invalid green_output_max_bytes (1..=255 or >16384) rejected
    assert!(
        OsProofVerifier::new(
            dir.path(),
            vec![rule_for_helper("helper_emit_4k_green", None)],
            builtin_redactor(),
        )
        .expect("base verifier")
        .with_green_output_max_bytes(Some(100))
        .is_err()
    );

    let verifier = OsProofVerifier::new(
        dir.path(),
        vec![
            rule_for_helper("helper_emit_4k_green", None),
            rule_for_helper("helper_emit_4k_red", None),
        ],
        builtin_redactor(),
    )
    .expect("verifier")
    .with_green_output_max_bytes(Some(512))
    .expect("valid green cap");

    // 1. GREEN emitting ~4 KiB compacts to <= 512 B with exact output_bytes & 64-hex BLAKE3 digest
    let green = verifier
        .execute_proof(
            &exe,
            &[
                "--exact",
                "helper_emit_4k_green",
                "--ignored",
                "--nocapture",
            ],
            10,
            16_384,
        )
        .expect("green proof");
    assert_eq!(green.exit_code, 0);
    assert!(green.truncated);
    assert!(green.output_snippet.len() <= 512);
    assert!(green.output_snippet.contains("[TRUNCATED "));
    assert!(green.output_bytes >= 4_020);
    let digest = green.output_blake3.as_deref().expect("blake3 digest");
    assert_eq!(digest.len(), 64);
    assert!(
        digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    );
    assert!(green.duration_ms < 10_000);

    // 2. RED emitting ~4 KiB keeps full untruncated failure trace despite green_output_max_bytes=512
    let red = verifier
        .execute_proof(
            &exe,
            &["--exact", "helper_emit_4k_red", "--ignored", "--nocapture"],
            10,
            16_384,
        )
        .expect("red proof");
    assert_eq!(red.exit_code, 1);
    assert!(
        !red.truncated,
        "RED proof must not use green compaction cap"
    );
    assert!(red.output_snippet.contains("RED_HEAD"));
    assert!(red.output_snippet.contains("RED_TAIL_STACKTRACE"));
    assert!(red.output_snippet.len() >= 4_020);
    assert_eq!(red.output_blake3, None);

    // 3. green_output_max_bytes = Some(0) omits GREEN snippet while retaining bytes + digest
    let zero_verifier = OsProofVerifier::new(
        dir.path(),
        vec![rule_for_helper("helper_emit_4k_green", None)],
        builtin_redactor(),
    )
    .expect("verifier")
    .with_green_output_max_bytes(Some(0))
    .expect("zero green cap");
    let compact_zero = zero_verifier
        .execute_proof(
            &exe,
            &[
                "--exact",
                "helper_emit_4k_green",
                "--ignored",
                "--nocapture",
            ],
            10,
            16_384,
        )
        .expect("zero green proof");
    assert_eq!(compact_zero.exit_code, 0);
    assert!(compact_zero.truncated);
    assert!(compact_zero.output_snippet.is_empty());
    assert!(compact_zero.output_bytes >= 4_020);
    assert_eq!(
        compact_zero.output_blake3.as_deref().map(str::len),
        Some(64)
    );
}
