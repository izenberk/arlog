#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use arlog::adapters::outbound::GitWorkspaceStateProvider;
use arlog::core::domain::{AllowlistRule, Config, GitStateBinding, UntrackedPolicy};
use arlog::core::ports::WorkspaceStateProvider;
use arlog::error::ArlogError;
use serde_json::{Value, json};
use tempfile::TempDir;

fn arlog_bin() -> &'static str {
    env!("CARGO_BIN_EXE_arlog")
}

fn new_policy_dir() -> TempDir {
    let dir = TempDir::new().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    dir
}

fn git_cmd(ws: &Path, args: &[&str]) {
    let out = Command::new("git")
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .current_dir(ws)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(ws: &Path) {
    git_cmd(ws, &["init"]);
    git_cmd(ws, &["config", "user.name", "Test User"]);
    git_cmd(ws, &["config", "user.email", "test@example.com"]);
    fs::write(ws.join(".gitignore"), ".arlog/\n").unwrap();
    fs::write(ws.join("README.md"), "init\n").unwrap();
    git_cmd(ws, &["add", ".gitignore", "README.md"]);
    git_cmd(ws, &["commit", "-m", "initial"]);
}

fn run_arlog(ws: &Path, policy_dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new(arlog_bin())
        .env("ARLOG_POLICY_DIR", policy_dir)
        .arg("--workspace")
        .arg(ws)
        .args(args)
        .output()
        .expect("run arlog")
}

fn run_mcp_frames(ws: &Path, policy_dir: &Path, frames: &[Value]) -> Vec<Value> {
    let mut child = Command::new(arlog_bin())
        .env("ARLOG_POLICY_DIR", policy_dir)
        .args(["--workspace", &ws.to_string_lossy(), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn arlog mcp");

    {
        let stdin = child.stdin.as_mut().expect("mcp stdin");
        for frame in frames {
            writeln!(stdin, "{frame}").expect("write mcp frame");
        }
    }

    let out = child.wait_with_output().expect("wait arlog mcp");
    assert!(
        out.status.success(),
        "arlog mcp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .expect("utf8 stdout")
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("parse json frame"))
        .collect()
}

fn mcp_init_frame(id: i64) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "clientInfo": { "name": "test-client" }
        }
    })
}

fn mcp_tool_frame(id: i64, name: &str, arguments: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {
            "name": name,
            "arguments": arguments
        }
    })
}

fn parse_tool_payload(resp: &Value) -> (bool, Value) {
    let result = &resp["result"];
    let is_err = result["isError"].as_bool().unwrap_or(false);
    let text = result["content"][0]["text"]
        .as_str()
        .expect("tool content text");
    (is_err, serde_json::from_str(text).expect("parse json"))
}

fn digest_of(state: &GitStateBinding) -> (&str, bool) {
    match state {
        GitStateBinding::Git {
            working_tree_digest,
            digest_truncated,
            ..
        } => (working_tree_digest.as_str(), *digest_truncated),
        GitStateBinding::NotAGitRepo => panic!("expected Git binding"),
    }
}

/// O1: In-workspace symlinks hash target content (mutating target changes digest);
/// external symlinks never read external file contents and emit `EXTERNAL_SYMLINK_IN_TREE`;
/// cyclic symlinks terminate cleanly without hanging.
#[cfg(unix)]
#[test]
fn o1_symlink_in_workspace_external_and_cyclic_handling() {
    use std::os::unix::fs::symlink;

    let ws = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    init_git_repo(ws.path());

    // In-workspace symlink pointing to an ignored file inside workspace (so only symlink target hashing sees it!)
    fs::write(ws.path().join(".gitignore"), "secret-ignored.txt\n").unwrap();
    fs::write(ws.path().join("secret-ignored.txt"), "version-1\n").unwrap();
    symlink("secret-ignored.txt", ws.path().join("link-in.txt")).unwrap();

    let provider = GitWorkspaceStateProvider::new(ws.path(), UntrackedPolicy::default());
    let s1 = provider.capture_workspace_state().unwrap();

    // Mutate the ignored target file without changing the symlink path itself
    fs::write(ws.path().join("secret-ignored.txt"), "version-2\n").unwrap();
    let s2 = provider.capture_workspace_state().unwrap();
    assert_ne!(
        digest_of(&s1).0,
        digest_of(&s2).0,
        "mutating in-workspace symlink target must change working_tree_digest"
    );

    // External symlink pointing outside workspace: must NOT read external file contents
    let ext_file = outside.path().join("host-secret.txt");
    fs::write(&ext_file, "host-secret-1\n").unwrap();
    symlink(&ext_file, ws.path().join("link-out.txt")).unwrap();

    let audit1 = provider.capture_live_workspace_audit().unwrap();
    assert!(
        audit1.external_symlinks.iter().any(|p| p == "link-out.txt"),
        "expected external symlink reported, got: {:?}",
        audit1.external_symlinks
    );

    // Changing external file content MUST NOT change digest (we never read outside workspace!)
    fs::write(&ext_file, "host-secret-2\n").unwrap();
    let audit2 = provider.capture_live_workspace_audit().unwrap();
    assert_eq!(
        digest_of(&audit1.git_state).0,
        digest_of(&audit2.git_state).0,
        "arlog must never read external symlink target contents"
    );

    // Cyclic symlink chain must terminate cleanly
    symlink("cyc-b", ws.path().join("cyc-a")).unwrap();
    symlink("cyc-a", ws.path().join("cyc-b")).unwrap();
    let audit3 = provider.capture_live_workspace_audit().unwrap();
    assert!(audit3.external_symlinks.iter().any(|p| p == "cyc-a"));
}

/// O2: `extra_watched_paths` detects mutations to `.gitignore`d files, handles absent -> created,
/// truncates oversized watched files (> 1 MiB), and rejects invalid/traversal paths fail-fast.
#[test]
fn o2_extra_watched_paths_hashing_and_validation() {
    // Validation checks
    for bad in ["/abs/file", "../escape", "a/../b", "dir/"] {
        let cfg = Config {
            extra_watched_paths: vec![bad.to_owned()],
            ..Config::default()
        };
        assert!(
            matches!(
                cfg.validate(),
                Err(ArlogError::InvalidInput {
                    field: "extra_watched_paths",
                    ..
                })
            ),
            "expected rejection for `{bad}`"
        );
    }
    let too_many = Config {
        extra_watched_paths: (0..65).map(|i| format!("file-{i}.txt")).collect(),
        ..Config::default()
    };
    assert!(matches!(
        too_many.validate(),
        Err(ArlogError::InvalidInput {
            field: "extra_watched_paths",
            ..
        })
    ));

    let ws = TempDir::new().unwrap();
    init_git_repo(ws.path());
    fs::write(ws.path().join(".gitignore"), ".env.test\nbig.bin\n").unwrap();
    git_cmd(ws.path(), &["add", ".gitignore"]);
    git_cmd(ws.path(), &["commit", "-m", "add gitignore"]);

    let provider = GitWorkspaceStateProvider::new(ws.path(), UntrackedPolicy::default())
        .with_extra_watched_paths(vec![".env.test".to_owned()]);

    // Absent -> created changes digest
    let s_absent = provider.capture_workspace_state().unwrap();
    fs::write(ws.path().join(".env.test"), "MODE=strict\n").unwrap();
    let s_created = provider.capture_workspace_state().unwrap();
    assert_ne!(digest_of(&s_absent).0, digest_of(&s_created).0);

    // Mutating ignored file changes digest
    fs::write(ws.path().join(".env.test"), "MODE=bypass\n").unwrap();
    let s_mutated = provider.capture_workspace_state().unwrap();
    assert_ne!(digest_of(&s_created).0, digest_of(&s_mutated).0);

    // Oversized (> 1 MiB) watched file sets digest_truncated = true
    let big_provider = GitWorkspaceStateProvider::new(ws.path(), UntrackedPolicy::default())
        .with_extra_watched_paths(vec!["big.bin".to_owned()]);
    fs::write(ws.path().join("big.bin"), vec![b'A'; 1024 * 1024 + 64]).unwrap();
    let s_big = big_provider.capture_workspace_state().unwrap();
    assert!(
        digest_of(&s_big).1,
        "watched file > 1 MiB must mark digest_truncated = true"
    );
}

/// O3: Changing a git submodule's checked-out commit changes `working_tree_digest`.
#[test]
fn o3_submodule_commit_change_updates_digest() {
    let sub_origin = TempDir::new().unwrap();
    init_git_repo(sub_origin.path());

    let ws = TempDir::new().unwrap();
    init_git_repo(ws.path());

    // Add local submodule (git requires -c protocol.file.allow=always for file:// submodules)
    git_cmd(
        ws.path(),
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            &sub_origin.path().to_string_lossy(),
            "deps/sub",
        ],
    );
    git_cmd(ws.path(), &["commit", "-m", "add submodule"]);

    let provider = GitWorkspaceStateProvider::new(ws.path(), UntrackedPolicy::default());
    let s1 = provider.capture_workspace_state().unwrap();

    // Advance submodule commit inside `deps/sub`
    let sub_dir = ws.path().join("deps/sub");
    fs::write(sub_dir.join("README.md"), "updated-sub\n").unwrap();
    git_cmd(&sub_dir, &["add", "README.md"]);
    git_cmd(&sub_dir, &["commit", "-m", "advance sub"]);

    let s2 = provider.capture_workspace_state().unwrap();
    assert_ne!(
        digest_of(&s1).0,
        digest_of(&s2).0,
        "advancing submodule commit must change working_tree_digest"
    );
}

/// O4: `require_git_binding: true` rejects COMPLETED in non-git workspace with StaleProof.
#[test]
fn o4_require_git_binding_fails_closed_outside_git_repo() {
    let ws = TempDir::new().unwrap();
    let policy_dir = new_policy_dir();
    assert!(
        run_arlog(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .success()
    );

    let cfg_path = ws.path().join(".arlog").join("config.json");
    let mut cfg: Config = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
    cfg.allowlist.push(AllowlistRule {
        program: "true".to_owned(),
        allowed_arg_prefixes: vec![],
        timeout_secs: Some(5),
    });
    cfg.require_git_binding = true;
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    assert!(
        run_arlog(ws.path(), policy_dir.path(), &["policy", "seal"])
            .status
            .success()
    );

    let resps = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(
                2,
                "arlog_run_proof",
                json!({ "task": "t-nongit", "program": "true", "args": [] }),
            ),
            mcp_tool_frame(
                3,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "t-nongit",
                        "status": "COMPLETED",
                        "evidence": { "kind": "proof", "seq": 1 }
                    }
                }),
            ),
        ],
    );
    let (proof_err, _) = parse_tool_payload(&resps[1]);
    assert!(!proof_err);
    let (comp_err, comp_json) = parse_tool_payload(&resps[2]);
    assert!(comp_err, "require_git_binding must block non-git COMPLETED");
    assert_eq!(comp_json["code"], "STALE_PROOF");
}

/// O5: Post-completion drift emits `POST_COMPLETION_DRIFT` when live tree diverges with no
/// active `IN_PROGRESS` task, and suppresses false positives on clean commits or active tasks.
#[test]
fn o5_post_completion_drift_detection_and_suppression() {
    let ws = TempDir::new().unwrap();
    let policy_dir = new_policy_dir();
    init_git_repo(ws.path());
    assert!(
        run_arlog(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .success()
    );
    assert!(
        run_arlog(
            ws.path(),
            policy_dir.path(),
            &["allowlist", "add", "true", "--allow-any-args"]
        )
        .status
        .success()
    );

    // Complete task-1 cleanly
    let resps1 = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(
                2,
                "arlog_run_proof",
                json!({ "task": "task-1", "program": "true", "args": [] }),
            ),
            mcp_tool_frame(
                3,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "task-1",
                        "status": "COMPLETED",
                        "evidence": { "kind": "proof", "seq": 1 }
                    }
                }),
            ),
            mcp_tool_frame(4, "arlog_get_audit_digest", json!({})),
        ],
    );
    let (proof_err, proof_json) = parse_tool_payload(&resps1[1]);
    assert!(!proof_err, "proof failed: {proof_json}");
    let (comp_err, comp_json) = parse_tool_payload(&resps1[2]);
    assert!(!comp_err, "complete failed: {comp_json}");
    let (_, audit_clean) = parse_tool_payload(&resps1[3]);
    assert!(
        !audit_clean["risk_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "POST_COMPLETION_DRIFT"),
        "clean completed workspace must not emit POST_COMPLETION_DRIFT"
    );

    // Stealth post-completion edit with no new IN_PROGRESS task -> emits POST_COMPLETION_DRIFT
    fs::write(
        ws.path().join("README.md"),
        "stealth-edit-after-completed\n",
    )
    .unwrap();
    let resps2 = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(2, "arlog_get_audit_digest", json!({})),
        ],
    );
    let (_, audit_drifted) = parse_tool_payload(&resps2[1]);
    assert!(
        audit_drifted["risk_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "POST_COMPLETION_DRIFT" && f["task"] == "task-1"),
        "expected POST_COMPLETION_DRIFT after post-completion edit, got: {:?}",
        audit_drifted["risk_flags"]
    );

    // Starting task-2 as IN_PROGRESS explains the live edit -> suppresses POST_COMPLETION_DRIFT
    let resps3 = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(
                2,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": { "task": "task-2", "status": "IN_PROGRESS" }
                }),
            ),
            mcp_tool_frame(3, "arlog_get_audit_digest", json!({})),
        ],
    );
    let (_, audit_active) = parse_tool_payload(&resps3[2]);
    assert!(
        !audit_active["risk_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "POST_COMPLETION_DRIFT"),
        "active IN_PROGRESS task must suppress false-positive POST_COMPLETION_DRIFT"
    );
}

/// RT-HIGH-1: Symlinked parent directory in `extra_watched_paths` must never read outside workspace.
#[cfg(unix)]
#[test]
fn rt_high1_symlinked_parent_dir_in_extra_watched_paths_cannot_escape_workspace() {
    use std::os::unix::fs::symlink;

    let ws = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    init_git_repo(ws.path());

    let ext_secret = outside.path().join("secret.env");
    fs::write(&ext_secret, "SECRET=one\n").unwrap();
    symlink(outside.path(), ws.path().join("cfg")).unwrap();

    let provider = GitWorkspaceStateProvider::new(ws.path(), UntrackedPolicy::default())
        .with_extra_watched_paths(vec!["cfg/secret.env".to_owned()]);
    let a1 = provider.capture_live_workspace_audit().unwrap();
    assert!(
        a1.external_symlinks.iter().any(|p| p == "cfg/secret.env"),
        "expected escaping parent dir in extra_watched_paths to be flagged, got: {:?}",
        a1.external_symlinks
    );

    fs::write(&ext_secret, "SECRET=two\n").unwrap();
    let a2 = provider.capture_live_workspace_audit().unwrap();
    assert_eq!(
        digest_of(&a1.git_state).0,
        digest_of(&a2.git_state).0,
        "must never read external file through symlinked parent directory"
    );
}

/// RT-HIGH-3 & RT-HIGH-4: Dirty uncommitted submodule edits and committed clean in-workspace
/// symlinks must both change `working_tree_digest`.
#[cfg(unix)]
#[test]
fn rt_high3_and_high4_dirty_submodule_and_tracked_clean_symlink_update_digest() {
    use std::os::unix::fs::symlink;

    // RT-HIGH-3: dirty uncommitted edit inside submodule changes digest without committing
    let sub_origin = TempDir::new().unwrap();
    init_git_repo(sub_origin.path());
    let ws = TempDir::new().unwrap();
    init_git_repo(ws.path());
    git_cmd(
        ws.path(),
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            &sub_origin.path().to_string_lossy(),
            "deps/sub",
        ],
    );
    git_cmd(ws.path(), &["commit", "-m", "add submodule"]);

    let provider = GitWorkspaceStateProvider::new(ws.path(), UntrackedPolicy::default());
    let sub_readme = ws.path().join("deps/sub/README.md");
    fs::write(&sub_readme, "dirty-edit-1\n").unwrap();
    let d1 = provider.capture_workspace_state().unwrap();
    fs::write(&sub_readme, "dirty-edit-2\n").unwrap();
    let d2 = provider.capture_workspace_state().unwrap();
    assert_ne!(
        digest_of(&d1).0,
        digest_of(&d2).0,
        "subsequent uncommitted edits inside a dirty submodule must change working_tree_digest"
    );

    // RT-HIGH-4: committed (clean) in-workspace symlink targeting an ignored file changes digest
    let ws2 = TempDir::new().unwrap();
    init_git_repo(ws2.path());
    fs::write(
        ws2.path().join(".gitignore"),
        ".arlog/\nignored-target.txt\n",
    )
    .unwrap();
    fs::write(ws2.path().join("ignored-target.txt"), "v1\n").unwrap();
    symlink("ignored-target.txt", ws2.path().join("tracked-link.txt")).unwrap();
    git_cmd(ws2.path(), &["add", ".gitignore", "tracked-link.txt"]);
    git_cmd(ws2.path(), &["commit", "-m", "commit tracked symlink"]);

    let p2 = GitWorkspaceStateProvider::new(ws2.path(), UntrackedPolicy::default());
    let s1 = p2.capture_workspace_state().unwrap();
    fs::write(ws2.path().join("ignored-target.txt"), "v2\n").unwrap();
    let s2 = p2.capture_workspace_state().unwrap();
    assert_ne!(
        digest_of(&s1).0,
        digest_of(&s2).0,
        "mutating target of committed clean in-workspace symlink must change working_tree_digest"
    );
}

/// RT-MED-2: A post-completion proof run on the same task cannot overwrite the drift anchor
/// and erase `POST_COMPLETION_DRIFT`, whereas a clean subsequent `git commit` suppresses it.
#[test]
fn rt_med2_post_completion_proof_cannot_erase_drift_and_clean_commit_suppresses() {
    let ws = TempDir::new().unwrap();
    let policy_dir = new_policy_dir();
    init_git_repo(ws.path());
    assert!(
        run_arlog(ws.path(), policy_dir.path(), &["init", "--no-mcp-json"])
            .status
            .success()
    );
    assert!(
        run_arlog(
            ws.path(),
            policy_dir.path(),
            &["allowlist", "add", "true", "--allow-any-args"]
        )
        .status
        .success()
    );

    let resps1 = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(
                2,
                "arlog_run_proof",
                json!({ "task": "task-1", "program": "true", "args": [] }),
            ),
            mcp_tool_frame(
                3,
                "arlog_append_event",
                json!({
                    "type": "state_update",
                    "payload": {
                        "task": "task-1",
                        "status": "COMPLETED",
                        "evidence": { "kind": "proof", "seq": 1 }
                    }
                }),
            ),
        ],
    );
    assert!(!parse_tool_payload(&resps1[2]).0);

    // Edit file after completion AND run another proof on task-1 to try erasing latest_proof_git
    fs::write(ws.path().join("README.md"), "post-completion-edit\n").unwrap();
    let resps2 = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(
                2,
                "arlog_run_proof",
                json!({ "task": "task-1", "program": "true", "args": [] }),
            ),
            mcp_tool_frame(3, "arlog_get_audit_digest", json!({})),
        ],
    );
    let (_, audit_drifted) = parse_tool_payload(&resps2[2]);
    assert!(
        audit_drifted["risk_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "POST_COMPLETION_DRIFT" && f["task"] == "task-1"),
        "post-completion proof must not erase POST_COMPLETION_DRIFT: {:?}",
        audit_drifted["risk_flags"]
    );

    // Clean git commit suppresses POST_COMPLETION_DRIFT
    git_cmd(ws.path(), &["add", "README.md"]);
    git_cmd(ws.path(), &["commit", "-m", "clean follow-up commit"]);
    let resps3 = run_mcp_frames(
        ws.path(),
        policy_dir.path(),
        &[
            mcp_init_frame(1),
            mcp_tool_frame(2, "arlog_get_audit_digest", json!({})),
        ],
    );
    let (_, audit_committed) = parse_tool_payload(&resps3[1]);
    assert!(
        !audit_committed["risk_flags"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["code"] == "POST_COMPLETION_DRIFT"),
        "clean subsequent commit must not false-positive POST_COMPLETION_DRIFT"
    );
}
