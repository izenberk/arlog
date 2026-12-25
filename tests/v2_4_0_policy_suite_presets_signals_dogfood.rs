#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;
use tempfile::TempDir;

use arlog::adapters::inbound::cli::workspace::WorkspaceRuntime;
use arlog::core::domain::{
    AuthorityTier, CompletionEvidence, DigestTruncationReason, EventDetail, GitStateBinding,
    TaskStatus, UntrackedPolicy, is_non_code_path, sanitize_truncated_path,
};
use arlog::core::ports::CommandPort;
use arlog::error::ArlogError;

fn arlog_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arlog")
}

fn new_policy_dir() -> TempDir {
    let dir = TempDir::new().expect("policy dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))
            .expect("chmod 0700 policy dir");
    }
    dir
}

fn run_arlog(cwd: &Path, policy_dir: &Path, args: &[&str]) -> Output {
    Command::new(arlog_bin())
        .current_dir(cwd)
        .env("ARLOG_POLICY_DIR", policy_dir)
        .env_remove("ARLOG_TZ")
        .env_remove("ARLOG_ACTOR")
        .env_remove("ARLOG_MODEL_ID")
        .args(args)
        .output()
        .expect("spawn arlog binary")
}

fn stdout_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr_str(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn init_git_repo(root: &Path) {
    let status = Command::new("git")
        .current_dir(root)
        .args(["init", "-b", "main"])
        .status()
        .expect("git init");
    assert!(status.success(), "git init failed");

    for (k, v) in [
        ("user.email", "test@example.com"),
        ("user.name", "Test Dev"),
    ] {
        let s = Command::new("git")
            .current_dir(root)
            .args(["config", k, v])
            .status()
            .expect("git config");
        assert!(s.success());
    }
    fs::write(root.join("README.md"), "# Test Repo\n").expect("write README");
    let add = Command::new("git")
        .current_dir(root)
        .args(["add", "README.md"])
        .status()
        .expect("git add");
    assert!(add.success());
    let commit = Command::new("git")
        .current_dir(root)
        .args(["commit", "-m", "initial"])
        .status()
        .expect("git commit");
    assert!(commit.success());
}

#[test]
fn o1_suite_crud_lock_seal_and_guardrails() {
    let dir = TempDir::new().expect("tempdir");
    let policy_dir = new_policy_dir();

    let init = run_arlog(dir.path(), policy_dir.path(), &["init", "--no-mcp-json"]);
    assert_eq!(init.status.code(), Some(0), "{}", stderr_str(&init));

    // Empty suite list exits 0
    let list_empty = run_arlog(dir.path(), policy_dir.path(), &["suite", "list"]);
    assert_eq!(list_empty.status.code(), Some(0));
    assert!(stdout_str(&list_empty).contains("no proof suites"));

    // Rejects --branch / --tz / --session
    let bad_branch = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["--branch", "main", "suite", "list"],
    );
    assert_eq!(bad_branch.status.code(), Some(2));
    let bad_tz = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["--tz", "UTC", "suite", "list"],
    );
    assert_eq!(bad_tz.status.code(), Some(2));

    // Adding a non-allowlisted command fails closed with exit 2
    let add_denied = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["suite", "add", "default", "--", "git", "--version"],
    );
    assert_eq!(
        add_denied.status.code(),
        Some(2),
        "stdout={} stderr={}",
        stdout_str(&add_denied),
        stderr_str(&add_denied)
    );

    // Allowlist git --version and add a denied arg pattern
    let allow = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["allowlist", "add", "git", "--prefix", "--version"],
    );
    assert_eq!(allow.status.code(), Some(0), "{}", stderr_str(&allow));
    let deny_pat = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["policy", "denied-args", "add", "--no-run"],
    );
    assert_eq!(deny_pat.status.code(), Some(0), "{}", stderr_str(&deny_pat));

    // Step matching denied_arg_patterns fails closed with exit 2
    let add_blocked_arg = run_arlog(
        dir.path(),
        policy_dir.path(),
        &[
            "suite",
            "add",
            "default",
            "--",
            "git",
            "--version",
            "--no-run",
        ],
    );
    assert_eq!(add_blocked_arg.status.code(), Some(2));

    // Valid suite add succeeds and auto-seals
    let add_ok = run_arlog(
        dir.path(),
        policy_dir.path(),
        &[
            "suite",
            "add",
            "default",
            "--timeout",
            "30",
            "--",
            "git",
            "--version",
        ],
    );
    assert_eq!(add_ok.status.code(), Some(0), "{}", stderr_str(&add_ok));

    let seal_status = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["policy", "status", "--json"],
    );
    assert_eq!(seal_status.status.code(), Some(0));
    let seal_json: Value = serde_json::from_str(&stdout_str(&seal_status)).expect("json");
    assert_eq!(seal_json["seal"]["status"], "sealed");

    // Append second step then --replace back to 1 step
    let add_2 = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["suite", "add", "default", "--", "git", "--version"],
    );
    assert_eq!(add_2.status.code(), Some(0));
    let show_json = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["suite", "show", "default", "--json"],
    );
    assert_eq!(show_json.status.code(), Some(0));
    let v: Value = serde_json::from_str(&stdout_str(&show_json)).expect("show json");
    assert_eq!(v["steps"].as_array().map(Vec::len), Some(2));

    let replace = run_arlog(
        dir.path(),
        policy_dir.path(),
        &[
            "suite",
            "add",
            "default",
            "--replace",
            "--",
            "git",
            "--version",
        ],
    );
    assert_eq!(replace.status.code(), Some(0));
    let show_after = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["suite", "show", "default", "--json"],
    );
    let v2: Value = serde_json::from_str(&stdout_str(&show_after)).expect("show json");
    assert_eq!(v2["steps"].as_array().map(Vec::len), Some(1));

    // Mark as required_completion_suite -> remove fails without --clear-required
    let set_req = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["policy", "set", "--required-suite", "default"],
    );
    assert_eq!(set_req.status.code(), Some(0), "{}", stderr_str(&set_req));

    let rm_blocked = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["suite", "remove", "default"],
    );
    assert_eq!(rm_blocked.status.code(), Some(2));

    // Tamper config.json -> suite remove fails with exit 3 (CONFIG_SEAL_MISMATCH)
    let cfg_path = dir.path().join(".arlog/config.json");
    let orig_cfg = fs::read_to_string(&cfg_path).expect("read config");
    fs::write(&cfg_path, format!("{orig_cfg}\n")).expect("tamper config");

    let rm_tampered = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["suite", "remove", "default", "--clear-required"],
    );
    assert_eq!(rm_tampered.status.code(), Some(3));

    // Restore original sealed config and remove with --clear-required
    fs::write(&cfg_path, &orig_cfg).expect("restore config");
    let rm_ok = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["suite", "remove", "default", "--clear-required"],
    );
    assert_eq!(rm_ok.status.code(), Some(0), "{}", stderr_str(&rm_ok));

    let show_pol = run_arlog(dir.path(), policy_dir.path(), &["policy", "show", "--json"]);
    assert_eq!(show_pol.status.code(), Some(0));
    let pol_json: Value = serde_json::from_str(&stdout_str(&show_pol)).expect("pol json");
    assert!(pol_json["config"]["required_completion_suite"].is_null());
    assert_eq!(pol_json["seal"]["status"], "sealed");
}

#[test]
fn o2_policy_show_set_list_editors_and_seal_guards() {
    let dir = TempDir::new().expect("tempdir");
    let policy_dir = new_policy_dir();

    let init = run_arlog(dir.path(), policy_dir.path(), &["init", "--no-mcp-json"]);
    assert_eq!(init.status.code(), Some(0));

    // policy set with no flags fails exit 2
    let empty_set = run_arlog(dir.path(), policy_dir.path(), &["policy", "set"]);
    assert_eq!(empty_set.status.code(), Some(2));

    // Update all scalar/enum policy knobs
    let set_all = run_arlog(
        dir.path(),
        policy_dir.path(),
        &[
            "policy",
            "set",
            "--suite-only",
            "true",
            "--require-git-binding",
            "true",
            "--require-local-env-proof",
            "true",
            "--allow-cross-task-proof-reuse",
            "true",
            "--git-untracked-policy",
            "names-only",
            "--proof-env-mode",
            "inherit",
            "--display-tz",
            "+07:00",
            "--green-output-max-bytes",
            "4096",
            "--lock-timeout-secs",
            "10",
        ],
    );
    assert_eq!(set_all.status.code(), Some(0), "{}", stderr_str(&set_all));

    // List editors: env passthrough/deny, denied-args, watched-paths
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "env", "add-passthrough", "CUSTOM_BUILD_VAR"]
        )
        .status
        .code(),
        Some(0)
    );
    // Hard-denied env key rejected with exit 2
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "env", "add-passthrough", "LD_PRELOAD"]
        )
        .status
        .code(),
        Some(2)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "env", "add-deny", "AWS_*"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "denied-args", "add", "--no-run"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "watched-paths", "add", "config/prod.toml"]
        )
        .status
        .code(),
        Some(0)
    );
    // Traversal path rejected with exit 2
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "watched-paths", "add", "../escape.toml"]
        )
        .status
        .code(),
        Some(2)
    );

    // Inspect JSON + text output
    let show_json = run_arlog(dir.path(), policy_dir.path(), &["policy", "show", "--json"]);
    assert_eq!(show_json.status.code(), Some(0));
    let v: Value = serde_json::from_str(&stdout_str(&show_json)).expect("show json");
    assert_eq!(v["seal"]["status"], "sealed");
    assert_eq!(v["config"]["suite_only"], true);
    assert_eq!(v["config"]["require_git_binding"], true);
    assert_eq!(v["config"]["require_local_env_proof"], true);
    assert_eq!(v["config"]["allow_cross_task_proof_reuse"], true);
    assert_eq!(v["config"]["git_untracked_policy"], "names_only");
    assert_eq!(v["config"]["proof_env"]["mode"], "inherit");
    assert_eq!(v["config"]["display_tz"], "+07:00");
    assert_eq!(v["config"]["green_output_max_bytes"], 4096);
    assert_eq!(v["config"]["lock_timeout_secs"], 10);
    assert_eq!(
        v["config"]["proof_env"]["passthrough"][0],
        "CUSTOM_BUILD_VAR"
    );
    assert_eq!(v["config"]["proof_env"]["extra_deny"][0], "AWS_*");
    assert_eq!(v["config"]["denied_arg_patterns"][0], "--no-run");
    assert_eq!(v["config"]["extra_watched_paths"][0], "config/prod.toml");

    let show_txt = run_arlog(dir.path(), policy_dir.path(), &["policy", "show"]);
    assert_eq!(show_txt.status.code(), Some(0));
    assert!(stdout_str(&show_txt).contains("Allow Cross-Task Reuse:     true"));

    // Clear resets and removals work and auto-seal
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &[
                "policy",
                "set",
                "--clear-display-tz",
                "--clear-green-output-max-bytes",
                "--clear-git-untracked-policy",
            ]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "env", "remove-passthrough", "CUSTOM_BUILD_VAR"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "env", "remove-deny", "AWS_*"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "denied-args", "remove", "--no-run"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "watched-paths", "remove", "config/prod.toml"]
        )
        .status
        .code(),
        Some(0)
    );

    // Tampered config.json blocks all mutating policy commands with exit 3
    let cfg_path = dir.path().join(".arlog/config.json");
    let orig = fs::read_to_string(&cfg_path).expect("read config");
    fs::write(&cfg_path, format!("{orig} ")).expect("tamper");
    for cmd in [
        &["policy", "set", "--suite-only", "false"][..],
        &["policy", "env", "add-passthrough", "FOO_VAR"][..],
        &["policy", "denied-args", "add", "--list"][..],
        &["policy", "watched-paths", "add", "a.txt"][..],
    ] {
        let out = run_arlog(dir.path(), policy_dir.path(), cmd);
        assert_eq!(
            out.status.code(),
            Some(3),
            "expected exit 3 for {cmd:?}, got stderr={}",
            stderr_str(&out)
        );
    }
}

#[test]
fn o3_expanded_init_presets_and_manifest_hints() {
    let policy_dir = new_policy_dir();
    let presets = [
        ("rust", "cargo"),
        ("node", "npm"),
        ("pnpm", "pnpm"),
        ("yarn", "yarn"),
        ("bun", "bun"),
        ("go", "go"),
        ("python", "pytest"),
        ("python-uv", "uv"),
    ];

    for (preset, expected_default_prog) in presets {
        let dir = TempDir::new().expect("tempdir");
        let init = run_arlog(
            dir.path(),
            policy_dir.path(),
            &["init", "--no-mcp-json", "--preset", preset],
        );
        assert_eq!(
            init.status.code(),
            Some(0),
            "preset {preset} failed: {}",
            stderr_str(&init)
        );
        let status = run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "status", "--json"],
        );
        assert_eq!(status.status.code(), Some(0));
        let st_json: Value = serde_json::from_str(&stdout_str(&status)).expect("status json");
        assert_eq!(st_json["seal"]["status"], "sealed");

        let show = run_arlog(
            dir.path(),
            policy_dir.path(),
            &["suite", "show", "default", "--json"],
        );
        assert_eq!(show.status.code(), Some(0));
        let suite_json: Value = serde_json::from_str(&stdout_str(&show)).expect("suite json");
        assert_eq!(suite_json["required"], true);
        assert_eq!(suite_json["steps"][0]["program"], expected_default_prog);
    }

    // Manifest hints for pnpm-lock.yaml, yarn.lock, bun.lock, uv.lock
    for (lockfile, expected_hint) in [
        ("pnpm-lock.yaml", "--preset pnpm"),
        ("yarn.lock", "--preset yarn"),
        ("bun.lock", "--preset bun"),
        ("uv.lock", "--preset python-uv"),
    ] {
        let dir = TempDir::new().expect("tempdir");
        fs::write(dir.path().join(lockfile), "").expect("write lockfile");
        // Also write package.json/pyproject.toml to confirm lockfile takes precedence
        fs::write(dir.path().join("package.json"), "{}").expect("write pkg");
        fs::write(dir.path().join("pyproject.toml"), "").expect("write pyproject");

        let init = run_arlog(dir.path(), policy_dir.path(), &["init", "--no-mcp-json"]);
        assert_eq!(init.status.code(), Some(0));
        assert!(
            stdout_str(&init).contains(expected_hint),
            "expected `{expected_hint}` for {lockfile}, got: {}",
            stdout_str(&init)
        );
    }
}

#[cfg(unix)]
#[test]
fn o4_cooperative_sigint_sigterm_shutdown_for_serve_and_tail_follow() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    // 1. arlog serve run -> SIGTERM -> graceful exit 0 within <= 2.5s
    let relay_dir = TempDir::new().expect("relay dir");
    let mut serve = Command::new(arlog_bin())
        .args([
            "serve",
            "run",
            "--data-dir",
            relay_dir.path().to_str().expect("utf8 path"),
            "--bind",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve run");

    let mut serve_stdout = BufReader::new(serve.stdout.take().expect("serve stdout"));
    let mut banner = String::new();
    serve_stdout
        .read_line(&mut banner)
        .expect("read listen banner");
    assert!(
        banner.contains("LISTENING on http://"),
        "unexpected serve banner: {banner}"
    );

    let start = Instant::now();
    let kill_status = Command::new("kill")
        .args(["-TERM", &serve.id().to_string()])
        .status()
        .expect("send SIGTERM to serve");
    assert!(kill_status.success());

    let output = serve.wait_with_output().expect("wait serve");
    let elapsed = start.elapsed();
    assert_eq!(
        output.status.code(),
        Some(0),
        "serve expected exit 0 on SIGTERM, stderr={}",
        stderr_str(&output)
    );
    assert!(
        elapsed < Duration::from_secs(3),
        "serve shutdown took too long: {elapsed:?}"
    );
    assert!(
        stderr_str(&output).contains("shutting down gracefully"),
        "expected graceful shutdown notice, stderr={}",
        stderr_str(&output)
    );

    // 2. arlog tail --follow --poll-ms 5000 -> SIGINT -> exits 0 in < 2s (not 5s!)
    let ws_dir = TempDir::new().expect("ws dir");
    let policy_dir = new_policy_dir();
    let init = run_arlog(ws_dir.path(), policy_dir.path(), &["init", "--no-mcp-json"]);
    assert_eq!(init.status.code(), Some(0));
    let goal = run_arlog(
        ws_dir.path(),
        policy_dir.path(),
        &["goal", "Signal shutdown test"],
    );
    assert_eq!(goal.status.code(), Some(0));

    let mut tail = Command::new(arlog_bin())
        .current_dir(ws_dir.path())
        .env("ARLOG_POLICY_DIR", policy_dir.path())
        .args(["tail", "--follow", "--poll-ms", "5000"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tail --follow");

    let mut tail_stdout = BufReader::new(tail.stdout.take().expect("tail stdout"));
    let mut first_line = String::new();
    tail_stdout
        .read_line(&mut first_line)
        .expect("read initial tail line");
    assert!(
        first_line.contains("Signal shutdown test"),
        "unexpected tail line: {first_line}"
    );

    let tail_start = Instant::now();
    let int_status = Command::new("kill")
        .args(["-INT", &tail.id().to_string()])
        .status()
        .expect("send SIGINT to tail");
    assert!(int_status.success());

    let tail_out = tail.wait_with_output().expect("wait tail");
    let tail_elapsed = tail_start.elapsed();
    assert_eq!(
        tail_out.status.code(),
        Some(0),
        "tail --follow expected exit 0 on SIGINT, stderr={}",
        stderr_str(&tail_out)
    );
    assert!(
        tail_elapsed < Duration::from_secs(2),
        "tail --follow should wake promptly (<2s), took {tail_elapsed:?}"
    );
    assert!(
        stderr_str(&tail_out).contains("shutting down gracefully"),
        "expected graceful shutdown notice, stderr={}",
        stderr_str(&tail_out)
    );
}

#[test]
fn o5_digest_truncated_path_and_reason_diagnostics() {
    let dir = TempDir::new().expect("tempdir");
    let policy_dir = new_policy_dir();
    init_git_repo(dir.path());

    assert_eq!(
        run_arlog(dir.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["allowlist", "add", "git", "--prefix", "--version"]
        )
        .status
        .code(),
        Some(0)
    );

    // 1. Clean proof: truncation_reasons and truncated_paths omitted from JSON
    let clean_prove = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["prove", "--task", "t-clean", "--", "git", "--version"],
    );
    assert_eq!(clean_prove.status.code(), Some(0));

    let show_clean = run_arlog(dir.path(), policy_dir.path(), &["show", "1", "--json"]);
    assert_eq!(show_clean.status.code(), Some(0));
    let clean_raw = stdout_str(&show_clean);
    assert!(!clean_raw.contains("truncation_reasons"));
    assert!(!clean_raw.contains("truncated_paths"));

    // 2. Oversized (> 1 MiB) untracked file triggers FileSize truncation with path diagnostic
    let big_file = dir.path().join("oversized_blob.bin");
    fs::write(&big_file, vec![b'A'; 1_100_000]).expect("write 1.1MB file");

    let trunc_prove = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["prove", "--task", "t-trunc", "--", "git", "--version"],
    );
    assert_eq!(trunc_prove.status.code(), Some(0));

    let show_trunc_json = run_arlog(dir.path(), policy_dir.path(), &["show", "2", "--json"]);
    assert_eq!(show_trunc_json.status.code(), Some(0));
    let v: Value = serde_json::from_str(&stdout_str(&show_trunc_json)).expect("show json");
    assert_eq!(v["event"]["payload"]["git_state"]["digest_truncated"], true);
    assert_eq!(
        v["event"]["payload"]["git_state"]["truncation_reasons"][0],
        "file_size"
    );
    assert_eq!(
        v["event"]["payload"]["git_state"]["truncated_paths"][0],
        "oversized_blob.bin"
    );

    // Text views (show, proof-detail, audit) all surface the truncated reason & path
    let show_txt = run_arlog(dir.path(), policy_dir.path(), &["show", "2"]);
    assert_eq!(show_txt.status.code(), Some(0));
    assert!(stdout_str(&show_txt).contains("reasons=[file_size]"));
    assert!(stdout_str(&show_txt).contains("oversized_blob.bin"));

    let detail_txt = run_arlog(dir.path(), policy_dir.path(), &["proof-detail", "2"]);
    assert_eq!(detail_txt.status.code(), Some(0));
    assert!(stdout_str(&detail_txt).contains("oversized_blob.bin"));

    let audit_json = run_arlog(dir.path(), policy_dir.path(), &["audit", "--json"]);
    assert_eq!(audit_json.status.code(), Some(0));
    assert!(stdout_str(&audit_json).contains("PROOF_DIGEST_TRUNCATED"));
    assert!(stdout_str(&audit_json).contains("oversized_blob.bin"));

    // Domain validation checks
    let bad_binding = GitStateBinding::Git {
        head_sha: None,
        is_dirty: false,
        working_tree_digest: "a".repeat(64),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: false,
        mutated_during_proof: false,
        truncation_reasons: vec![DigestTruncationReason::FileSize],
        truncated_paths: vec![],
    };
    assert!(matches!(
        bad_binding.validate(),
        Err(ArlogError::InvalidInput { .. })
    ));

    let too_many_paths = GitStateBinding::Git {
        head_sha: None,
        is_dirty: true,
        working_tree_digest: "a".repeat(64),
        untracked_policy: UntrackedPolicy::IncludeContent,
        digest_truncated: true,
        mutated_during_proof: false,
        truncation_reasons: vec![DigestTruncationReason::FileCount],
        truncated_paths: (0..17).map(|i| format!("file_{i}.txt")).collect(),
    };
    assert!(matches!(
        too_many_paths.validate(),
        Err(ArlogError::InvalidInput { .. })
    ));

    let sanitized = sanitize_truncated_path("bad\u{202E}\x07path.txt");
    assert!(!sanitized.contains('\u{202E}'));
    assert!(!sanitized.contains('\x07'));
}

#[test]
fn o6_opt_in_clean_tree_cross_task_proof_reuse() {
    let dir = TempDir::new().expect("tempdir");
    let policy_dir = new_policy_dir();
    init_git_repo(dir.path());

    assert_eq!(
        run_arlog(dir.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["allowlist", "add", "git", "--prefix", "--version"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["suite", "add", "default", "--", "git", "--version"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "set", "--required-suite", "default"]
        )
        .status
        .code(),
        Some(0)
    );

    // Run clean GREEN proof on task-a (seq #1)
    let prove_a = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["prove", "--task", "task-a", "--suite", "default"],
    );
    assert_eq!(prove_a.status.code(), Some(0), "{}", stderr_str(&prove_a));

    // Default policy (allow_cross_task_proof_reuse: false) rejects task-b citing task-a's proof #1
    {
        let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).expect("open runtime");
        let err = rt
            .command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "task-b".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::Proof { seq: 1 }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect_err("cross-task reuse must fail when policy is false");
        assert!(matches!(err, ArlogError::InvalidCompletionEvidence { .. }));
    }

    // Enable allow_cross_task_proof_reuse via Tier-2 CLI
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "set", "--allow-cross-task-proof-reuse", "true"]
        )
        .status
        .code(),
        Some(0)
    );

    // Now task-b (Proof) and task-b2 (ProofSet) succeed on clean HEAD!
    {
        let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).expect("open runtime");
        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "task-b".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::Proof { seq: 1 }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect("clean-tree cross-task Proof reuse should succeed");

        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "task-b2".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::ProofSet { seqs: vec![1] }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect("clean-tree cross-task ProofSet reuse should succeed");
    }

    // Audit emits LOW CROSS_TASK_PROOF_REUSE and ZERO MISSING_REQUIRED_SUITE_PROOF
    let audit = run_arlog(dir.path(), policy_dir.path(), &["audit", "--json"]);
    assert_eq!(audit.status.code(), Some(0));
    let audit_v: Value = serde_json::from_str(&stdout_str(&audit)).expect("audit json");
    let flags = audit_v["risk_flags"].as_array().expect("risk_flags");
    assert!(
        flags
            .iter()
            .any(|f| f["code"] == "CROSS_TASK_PROOF_REUSE" && f["severity"] == "LOW"),
        "expected LOW CROSS_TASK_PROOF_REUSE in {flags:?}"
    );
    assert!(
        !flags
            .iter()
            .any(|f| f["code"] == "MISSING_REQUIRED_SUITE_PROOF"),
        "unexpected MISSING_REQUIRED_SUITE_PROOF in {flags:?}"
    );

    // Dirtying a file blocks cross-task reuse with StaleProof
    fs::write(dir.path().join("README.md"), "# Modified\n").expect("dirty tree");
    {
        let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).expect("open runtime");
        let err = rt
            .command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "task-c".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::Proof { seq: 1 }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect_err("dirty tree must block cross-task reuse");
        assert!(matches!(err, ArlogError::StaleProof { .. }));
    }

    // Restore clean tree, clear required suite, allowlist `git rev-parse`, and record a newer RED proof on task-d
    fs::write(dir.path().join("README.md"), "# Test Repo\n").expect("restore clean");
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "set", "--clear-required-suite"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &[
                "allowlist",
                "add",
                "git",
                "--prefix",
                "rev-parse",
                "--replace"
            ]
        )
        .status
        .code(),
        Some(0)
    );
    let red = run_arlog(
        dir.path(),
        policy_dir.path(),
        &[
            "prove",
            "--task",
            "task-d",
            "--allow-red",
            "--",
            "git",
            "rev-parse",
            "--verify",
            "nonexistent-ref-xyz",
        ],
    );
    assert_eq!(red.status.code(), Some(0));
    {
        let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).expect("open runtime");
        let err = rt
            .command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "task-d".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::Proof { seq: 1 }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect_err("cross-task proof predating task-d's RED proof must fail");
        assert!(matches!(err, ArlogError::InvalidCompletionEvidence { .. }));
    }
}

#[test]
fn o7_verifiable_tier2_non_code_proof_waivers() {
    // Unit checks on deterministic non-code path classifier
    assert!(is_non_code_path("docs/guide.md"));
    assert!(is_non_code_path("docs/sub/arch.png"));
    assert!(is_non_code_path("README.md"));
    assert!(is_non_code_path("LICENSE"));
    assert!(is_non_code_path("LICENSE-MIT"));
    assert!(is_non_code_path("CHANGELOG.md"));
    assert!(is_non_code_path(".arlog/HANDOFF.md"));
    assert!(!is_non_code_path("src/lib.rs"));
    assert!(!is_non_code_path("Cargo.toml"));
    assert!(!is_non_code_path("LICENSE.rs"));
    assert!(!is_non_code_path("docs/../src/lib.rs"));
    assert!(!is_non_code_path("/etc/passwd"));

    let dir = TempDir::new().expect("tempdir");
    let policy_dir = new_policy_dir();
    assert_eq!(
        run_arlog(dir.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .code(),
        Some(0)
    );

    // Passing --waiver-kind without --waive-proof fails exit 2
    let bad_decide = run_arlog(
        dir.path(),
        policy_dir.path(),
        &[
            "decide",
            "--task",
            "docs-task",
            "--waiver-kind",
            "non-code",
            "--decision",
            "Docs only",
            "--rationale",
            "No code",
        ],
    );
    assert_eq!(bad_decide.status.code(), Some(2));

    // Issue Tier-2 non-code waiver for docs-task (seq #1)
    let ok_decide = run_arlog(
        dir.path(),
        policy_dir.path(),
        &[
            "decide",
            "--task",
            "docs-task",
            "--waive-proof",
            "--waiver-kind",
            "non-code",
            "--decision",
            "Docs update approved",
            "--rationale",
            "Only markdown files edited",
        ],
    );
    assert_eq!(
        ok_decide.status.code(),
        Some(0),
        "{}",
        stderr_str(&ok_decide)
    );

    let show_dec = run_arlog(dir.path(), policy_dir.path(), &["show", "1"]);
    assert_eq!(show_dec.status.code(), Some(0));
    assert!(stdout_str(&show_dec).contains("Waiver Kind:  non_code"));

    // Record docs-only FileDiff + complete docs-task with waiver #1
    {
        let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).expect("open runtime");
        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::FileDiff {
                    task: Some("docs-task".to_owned()),
                    path: "docs/guide.md".to_owned(),
                    paths: vec!["docs/guide.md".to_owned(), "README.md".to_owned()],
                    added: 10,
                    removed: 2,
                    summary: "Updated docs".to_owned(),
                },
            )
            .expect("append docs diff");
        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "docs-task".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::HumanWaiver { decision_seq: 1 }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect("complete docs-task");
    }

    // Audit classifies docs-task as LOW NON_CODE_WAIVER_COMPLETION; --fail-on high exits 0!
    let audit_docs = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["audit", "--json", "--fail-on", "high"],
    );
    assert_eq!(
        audit_docs.status.code(),
        Some(0),
        "stdout={}",
        stdout_str(&audit_docs)
    );
    let v_docs: Value = serde_json::from_str(&stdout_str(&audit_docs)).expect("audit json");
    let flags_docs = v_docs["risk_flags"].as_array().expect("risk_flags");
    assert!(
        flags_docs
            .iter()
            .any(|f| f["code"] == "NON_CODE_WAIVER_COMPLETION" && f["severity"] == "LOW"),
        "expected LOW NON_CODE_WAIVER_COMPLETION in {flags_docs:?}"
    );
    assert!(
        !flags_docs
            .iter()
            .any(|f| f["code"] == "WAIVER_COMPLETION" || f["code"] == "NON_CODE_WAIVER_CODE_DIFF"),
        "unexpected high waiver flag in {flags_docs:?}"
    );

    // Issue non-code waiver for mixed-task (seq #4) that actually edits src/lib.rs
    let dec_mixed = run_arlog(
        dir.path(),
        policy_dir.path(),
        &[
            "decide",
            "--task",
            "mixed-task",
            "--waive-proof",
            "--waiver-kind",
            "non-code",
            "--decision",
            "Waived",
            "--rationale",
            "Thought docs only",
        ],
    );
    assert_eq!(dec_mixed.status.code(), Some(0));
    {
        let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).expect("open runtime");
        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::FileDiff {
                    task: Some("mixed-task".to_owned()),
                    path: "src/lib.rs".to_owned(),
                    paths: vec!["src/lib.rs".to_owned()],
                    added: 5,
                    removed: 1,
                    summary: "Touched Rust code".to_owned(),
                },
            )
            .expect("append code diff");
        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "mixed-task".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::HumanWaiver { decision_seq: 4 }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect("complete mixed-task");
    }

    // Audit escalates mixed-task to HIGH NON_CODE_WAIVER_CODE_DIFF and fails --fail-on high (exit 1)!
    let audit_mixed = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["audit", "--json", "--fail-on", "high"],
    );
    assert_eq!(audit_mixed.status.code(), Some(1));
    let v_mixed: Value = serde_json::from_str(&stdout_str(&audit_mixed)).expect("audit json");
    let flags_mixed = v_mixed["risk_flags"].as_array().expect("risk_flags");
    assert!(
        flags_mixed.iter().any(|f| {
            f["code"] == "NON_CODE_WAIVER_CODE_DIFF"
                && f["severity"] == "HIGH"
                && f["detail"]
                    .as_str()
                    .is_some_and(|d| d.contains("src/lib.rs"))
        }),
        "expected HIGH NON_CODE_WAIVER_CODE_DIFF mentioning src/lib.rs in {flags_mixed:?}"
    );
}

#[test]
fn o8_docs_caps_and_slice42_cli_reference_coverage() {
    let skill_md = fs::read_to_string("skills/arlog-ops/SKILL.md").expect("read SKILL.md");
    let cli_md =
        fs::read_to_string("skills/arlog-ops/references/cli.md").expect("read references/cli.md");
    assert!(
        skill_md.len() <= 5_500,
        "SKILL.md exceeded slim 5.5 KiB target: {} B",
        skill_md.len()
    );
    assert!(
        cli_md.len() <= 16_384,
        "references/cli.md exceeded 16 KiB cap: {} B",
        cli_md.len()
    );
    for expected in [
        "arlog suite list",
        "arlog suite add",
        "arlog suite remove",
        "arlog policy show",
        "arlog policy set",
        "arlog policy env",
        "python-uv",
        "--waiver-kind",
    ] {
        assert!(
            cli_md.contains(expected),
            "references/cli.md missing `{expected}`"
        );
    }
}

#[test]
fn rt_h1_h2_cross_task_source_failure_and_mixed_proof_set() {
    let dir = TempDir::new().expect("tempdir");
    let policy_dir = new_policy_dir();
    init_git_repo(dir.path());

    assert_eq!(
        run_arlog(dir.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &[
                "allowlist",
                "add",
                "git",
                "--prefix",
                "--version",
                "--prefix",
                "rev-parse",
            ]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["policy", "set", "--allow-cross-task-proof-reuse", "true"]
        )
        .status
        .code(),
        Some(0)
    );

    // task-a: GREEN #1, then RED #2 on the same clean commit
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["prove", "--task", "task-a", "--", "git", "--version"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &[
                "prove",
                "--task",
                "task-a",
                "--allow-red",
                "--",
                "git",
                "rev-parse",
                "--verify",
                "no-such-ref-xyz",
            ]
        )
        .status
        .code(),
        Some(0)
    );

    // HIGH-1: task-b must NOT launder task-a's invalidated proof #1 (predates task-a's RED #2)
    {
        let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).expect("open runtime");
        let err = rt
            .command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "task-b".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::Proof { seq: 1 }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect_err("HIGH-1: invalidated source-task proof must be rejected");
        assert!(matches!(err, ArlogError::InvalidCompletionEvidence { .. }));
    }

    // HIGH-2: task-c runs clean GREEN #3; task-d runs clean GREEN #4 then #5;
    // mixed ProofSet [3, 4] for task-d omits latest same-task proof #5 and must fail!
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["prove", "--task", "task-c", "--", "git", "--version"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["prove", "--task", "task-d", "--", "git", "--version"]
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["prove", "--task", "task-d", "--", "git", "--version"]
        )
        .status
        .code(),
        Some(0)
    );
    {
        let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).expect("open runtime");
        let err = rt
            .command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "task-d".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::ProofSet { seqs: vec![3, 4] }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect_err("HIGH-2: mixed ProofSet skipping latest same-task proof #5 must fail");
        assert!(matches!(err, ArlogError::InvalidCompletionEvidence { .. }));

        // Including latest same-task proof #5 alongside cross-task #3 succeeds
        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "task-d".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::ProofSet { seqs: vec![3, 5] }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect("mixed ProofSet including latest same-task proof #5 should succeed");
    }
}

#[test]
fn rt_h3_m4_non_code_waiver_bypasses_and_license_variants() {
    // MEDIUM-4: extensionless LICENSE_* / CHANGELOG_* allowed; code extensions under docs/.arlog rejected
    assert!(is_non_code_path("LICENSE_MIT"));
    assert!(is_non_code_path("LICENSE_APACHE"));
    assert!(is_non_code_path("CHANGELOG_2026"));
    assert!(is_non_code_path("docs/NOTES"));
    assert!(!is_non_code_path("docs/build.rs"));
    assert!(!is_non_code_path(".arlog/config.json"));
    assert!(!is_non_code_path("docs/readme.md, src/lib.rs"));

    let dir = TempDir::new().expect("tempdir");
    let policy_dir = new_policy_dir();
    assert_eq!(
        run_arlog(dir.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .code(),
        Some(0)
    );

    // Task 1: path="src/lib.rs" alongside paths=["docs/guide.md"] must trigger HIGH!
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &[
                "decide",
                "--task",
                "t-smuggle-path",
                "--waive-proof",
                "--waiver-kind",
                "non-code",
                "--decision",
                "Waived",
                "--rationale",
                "Docs",
            ]
        )
        .status
        .code(),
        Some(0)
    );
    // Task 2: comma-smuggling inside `paths` under `docs/` must trigger HIGH!
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &[
                "decide",
                "--task",
                "t-comma",
                "--waive-proof",
                "--waiver-kind",
                "non-code",
                "--decision",
                "Waived",
                "--rationale",
                "Docs",
            ]
        )
        .status
        .code(),
        Some(0)
    );
    // Task 3: code artifact in StateUpdate.artifacts must trigger HIGH!
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &[
                "decide",
                "--task",
                "t-artifact",
                "--waive-proof",
                "--waiver-kind",
                "non-code",
                "--decision",
                "Waived",
                "--rationale",
                "Docs",
            ]
        )
        .status
        .code(),
        Some(0)
    );

    {
        let rt = WorkspaceRuntime::open(dir.path().to_path_buf()).expect("open runtime");
        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::FileDiff {
                    task: Some("t-smuggle-path".to_owned()),
                    path: "src/lib.rs".to_owned(),
                    paths: vec!["docs/guide.md".to_owned()],
                    added: 1,
                    removed: 0,
                    summary: "Attempt path smuggling".to_owned(),
                },
            )
            .expect("diff 1");
        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "t-smuggle-path".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::HumanWaiver { decision_seq: 1 }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect("complete 1");

        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::FileDiff {
                    task: Some("t-comma".to_owned()),
                    path: "docs/readme.md, src/lib.rs".to_owned(),
                    paths: vec!["docs/readme.md, src/lib.rs".to_owned()],
                    added: 1,
                    removed: 0,
                    summary: "Comma smuggling".to_owned(),
                },
            )
            .expect("diff 2");
        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "t-comma".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::HumanWaiver { decision_seq: 2 }),
                    note: None,
                    artifacts: vec![],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect("complete 2");

        rt.command
            .append_event(
                "main",
                "agent",
                AuthorityTier::AgentRecorded,
                EventDetail::StateUpdate {
                    task: "t-artifact".to_owned(),
                    status: TaskStatus::Completed,
                    evidence: Some(CompletionEvidence::HumanWaiver { decision_seq: 3 }),
                    note: None,
                    artifacts: vec!["src/main.rs".to_owned()],
                    spec_path: None,
                    context_files: vec![],
                    depends_on: vec![],
                    claim: None,
                },
            )
            .expect("complete 3");
    }

    let audit = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["audit", "--json", "--fail-on", "high"],
    );
    assert_eq!(audit.status.code(), Some(1));
    let v: Value = serde_json::from_str(&stdout_str(&audit)).expect("audit json");
    let flags = v["risk_flags"].as_array().expect("risk_flags");
    for task_name in ["t-smuggle-path", "t-comma", "t-artifact"] {
        assert!(
            flags.iter().any(|f| {
                f["code"] == "NON_CODE_WAIVER_CODE_DIFF"
                    && f["severity"] == "HIGH"
                    && f["task"] == task_name
            }),
            "expected HIGH NON_CODE_WAIVER_CODE_DIFF for {task_name} in {flags:?}"
        );
    }
}

#[test]
fn rt_m1_m2_suite_sanitization_and_corrupt_tamper_seal_precedence() {
    let dir = TempDir::new().expect("tempdir");
    let policy_dir = new_policy_dir();
    assert_eq!(
        run_arlog(dir.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &["allowlist", "add", "git", "--prefix", "--version"]
        )
        .status
        .code(),
        Some(0)
    );

    // MEDIUM-1: ANSI/BiDi sequences in proof_suites args are sanitized in `suite show`
    assert_eq!(
        run_arlog(
            dir.path(),
            policy_dir.path(),
            &[
                "suite",
                "add",
                "ansi-test",
                "--",
                "git",
                "--version",
                "\x1b[31mred\u{202E}spoof",
            ]
        )
        .status
        .code(),
        Some(0)
    );
    let show = run_arlog(
        dir.path(),
        policy_dir.path(),
        &["suite", "show", "ansi-test"],
    );
    assert_eq!(show.status.code(), Some(0));
    let txt = stdout_str(&show);
    assert!(!txt.contains('\x1b'), "ANSI escape leaked into suite show");
    assert!(!txt.contains('\u{202E}'), "BiDi RLO leaked into suite show");

    // MEDIUM-2: Corrupt/malformed JSON written to a sealed config.json MUST return exit 3
    // (CONFIG_SEAL_MISMATCH) on policy status, policy show, policy set, and suite add!
    let cfg_path = dir.path().join(".arlog/config.json");
    fs::write(&cfg_path, "{corrupt_tampered_json").expect("corrupt config");
    for cmd in [
        &["policy", "status"][..],
        &["policy", "show"][..],
        &["policy", "set", "--suite-only", "true"][..],
        &["suite", "add", "default", "--", "git", "--version"][..],
    ] {
        let out = run_arlog(dir.path(), policy_dir.path(), cmd);
        assert_eq!(
            out.status.code(),
            Some(3),
            "MEDIUM-2: expected exit 3 on corrupt tampered config for {cmd:?}, got stderr={}",
            stderr_str(&out)
        );
    }
}
