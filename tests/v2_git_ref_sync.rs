#![forbid(unsafe_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(unix)]
use std::time::Instant;

use arlog::adapters::inbound::cli::skill::{EMBEDDED_ARLOG_CLI_REF, EMBEDDED_ARLOG_OPS_SKILL};
use arlog::adapters::inbound::mcp::protocol::{
    MCP_INITIALIZE_INSTRUCTIONS, MCP_READ_ONLY_INSTRUCTIONS,
};
use arlog::adapters::outbound::crypto::KEYSTORE_ENV_VAR;
use arlog::adapters::outbound::{
    Blake3Hasher, FileStore, GitRefSyncTransport, SystemClock, redact_credentials_in_text,
    redact_remote_url,
};
use arlog::core::domain::{
    BranchMeta, GENESIS_HASH, MAX_EMBEDDED_CLI_REF_BYTES, MAX_EMBEDDED_CORE_SKILL_BYTES,
    MAX_MCP_INSTRUCTIONS_BYTES, MachineRegistry, PlannedBranchWrite, SessionState, SyncHeadPointer,
    SyncPlan, format_machine_sync_ref, parse_machine_sync_ref, validate_git_remote_name,
    validate_sync_timeout_secs,
};
use arlog::core::ports::{LedgerStore, SyncTransport};
use arlog::error::ArlogError;
use serde_json::Value;
use tempfile::TempDir;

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

fn run_git(dir: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "test-user")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "test-user")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .output()
        .expect("spawn git binary")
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

fn init_bare_and_clones(names: &[&str]) -> (TempDir, PathBuf, Vec<PathBuf>) {
    let root = TempDir::new().expect("tempdir");
    let bare = root.path().join("remote.git");
    fs::create_dir_all(&bare).unwrap();
    assert_ok(&run_git(&bare, &["init", "--bare"]), "git init --bare");

    let seed = root.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    assert_ok(&run_git(&seed, &["init"]), "git init seed");
    fs::write(seed.join(".gitignore"), ".arlog/\n").unwrap();
    fs::write(seed.join("README.txt"), "hello repo\n").unwrap();
    assert_ok(&run_git(&seed, &["add", "."]), "git add seed");
    assert_ok(
        &run_git(&seed, &["commit", "-m", "initial commit"]),
        "git commit seed",
    );
    assert_ok(
        &run_git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]),
        "git remote add origin",
    );
    assert_ok(
        &run_git(&seed, &["push", "-u", "origin", "HEAD"]),
        "git push seed",
    );

    let mut clones = Vec::with_capacity(names.len());
    for name in names {
        let dest = root.path().join(name);
        assert_ok(
            &run_git(
                root.path(),
                &["clone", bare.to_str().unwrap(), dest.to_str().unwrap()],
            ),
            &format!("git clone {name}"),
        );
        clones.push(dest);
    }

    (root, bare, clones)
}

fn git_snapshot(repo: &Path) -> (String, String, String, String) {
    let status = assert_ok(&run_git(repo, &["status", "--porcelain"]), "git status");
    let branches = assert_ok(&run_git(repo, &["branch", "--all"]), "git branch");
    let tags = assert_ok(&run_git(repo, &["tag"]), "git tag");
    let head = assert_ok(&run_git(repo, &["rev-parse", "HEAD"]), "git head");
    (status, branches, tags, head)
}

fn machine_pubkey(ws: &Path, ks: &Path, machine_id: &str) -> String {
    let out = assert_ok(
        &run_arlog(ws, ks, &["machine", "list", "--json"]),
        "machine list",
    );
    let doc: Value = serde_json::from_str(&out).expect("parse machine list JSON");
    doc["machines"][machine_id]["public_key"]
        .as_str()
        .expect("public_key")
        .to_owned()
}

fn workspace_id_of(ws: &Path, ks: &Path) -> String {
    let out = assert_ok(
        &run_arlog(ws, ks, &["machine", "list", "--json"]),
        "machine list",
    );
    let doc: Value = serde_json::from_str(&out).expect("parse machine list JSON");
    doc["workspace_id"]
        .as_str()
        .expect("workspace_id")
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

#[test]
fn o1_end_to_end_git_orphan_ref_push_bootstrap_pull_zero_pollution() {
    let (root, bare, clones) = init_bare_and_clones(&["ws_a", "ws_b"]);
    let ws_a = &clones[0];
    let ws_b = &clones[1];
    let ks_a = root.path().join("ks_a");
    let ks_b = root.path().join("ks_b");

    // Machine A initializes, adds local allowlist rule, enrolls `desktop`, logs secret goal text.
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(
            ws_a,
            &ks_a,
            &["allowlist", "add", "cargo", "--prefix", "test"],
        ),
        "allowlist A",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "machine init A",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["goal", "TOP_SECRET_GOAL_TEXT_99441"]),
        "goal A1",
    );

    let snap_a_before = git_snapshot(ws_a);
    let push_json = assert_ok(
        &run_arlog(ws_a, &ks_a, &["sync", "push", "--json"]),
        "push A",
    );
    let push_doc: Value = serde_json::from_str(&push_json).expect("push JSON");
    let ws_id = workspace_id_of(ws_a, &ks_a);
    let expected_ref = format_machine_sync_ref(&ws_id, "desktop").unwrap();
    assert_eq!(push_doc["remote_ref"], expected_ref);
    assert_eq!(push_doc["workspace_id"], ws_id);
    assert_eq!(push_doc["sender_machine_id"], "desktop");
    assert_eq!(
        git_snapshot(ws_a),
        snap_a_before,
        "push must not pollute git state"
    );

    // Inspect bare remote: orphan commit, neutral metadata, single bundle.arlog blob, zero plaintext leak.
    let commit_oid = push_doc["commit_oid"].as_str().expect("commit_oid");
    let parents = assert_ok(
        &run_git(&bare, &["rev-list", "--parents", "-n", "1", commit_oid]),
        "parents",
    );
    assert_eq!(
        parents.split_whitespace().count(),
        1,
        "remote sync commit must be an orphan commit with zero parents"
    );
    let commit_raw = assert_ok(
        &run_git(&bare, &["cat-file", "commit", commit_oid]),
        "cat commit",
    );
    assert!(commit_raw.contains("author arlog <arlog@local> 0 +0000"));
    assert!(commit_raw.contains("arlog e2ee sync snapshot"));
    assert!(!commit_raw.contains("TOP_SECRET_GOAL_TEXT_99441"));

    let ls_tree = assert_ok(
        &run_git(&bare, &["ls-tree", "--full-tree", commit_oid]),
        "ls-tree",
    );
    assert_eq!(ls_tree.lines().count(), 1);
    assert!(ls_tree.contains("100644 blob "));
    assert!(ls_tree.trim_end().ends_with("\tbundle.arlog"));

    let blob_raw = run_git(
        &bare,
        &["cat-file", "blob", &format!("{commit_oid}:bundle.arlog")],
    );
    assert!(blob_raw.status.success());
    assert!(blob_raw.stdout.starts_with(b"ARLOGBN2"));
    assert!(
        !String::from_utf8_lossy(&blob_raw.stdout).contains("TOP_SECRET_GOAL_TEXT_99441"),
        "encrypted remote blob must not leak plaintext event content"
    );
    assert!(
        !String::from_utf8_lossy(&blob_raw.stdout).contains("allowed_arg_prefixes"),
        "encrypted remote blob must not leak .arlog/config.json"
    );

    // Machine B bootstraps fresh workspace with its own local config, imports recovery key, pulls!
    let token = export_recovery(ws_a, &ks_a);
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    assert_ok(
        &run_arlog(
            ws_b,
            &ks_b,
            &["allowlist", "add", "pytest", "--prefix", "-q"],
        ),
        "allowlist B",
    );
    let config_b_before = fs::read(ws_b.join(".arlog/config.json")).unwrap();
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["key", "import-recovery", "--token", &token]),
        "import recovery B",
    );

    let snap_b_before = git_snapshot(ws_b);
    let pull_b_json = assert_ok(
        &run_arlog(ws_b, &ks_b, &["sync", "pull", "--json"]),
        "bootstrap pull B",
    );
    let pull_b_doc: Value = serde_json::from_str(&pull_b_json).expect("pull B JSON");
    assert_eq!(pull_b_doc["workspace_id"], ws_id);
    assert_eq!(pull_b_doc["applied"], true);
    assert_eq!(
        git_snapshot(ws_b),
        snap_b_before,
        "pull must not pollute git state"
    );
    assert_eq!(
        fs::read(ws_b.join(".arlog/config.json")).unwrap(),
        config_b_before,
        "sync pull must never modify local .arlog/config.json"
    );
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["verify"]),
        "verify B after bootstrap",
    );
    let status_b = assert_ok(&run_arlog(ws_b, &ks_b, &["status", "--json"]), "status B");
    assert!(status_b.contains("TOP_SECRET_GOAL_TEXT_99441"));

    // Machine B enrolls as `laptop`, appends a new goal, and pushes to its own ref (zero contention).
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["machine", "init", "--id", "laptop"]),
        "machine init B",
    );
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["goal", "Goal from laptop"]),
        "goal B2",
    );
    assert_ok(&run_arlog(ws_b, &ks_b, &["sync", "push"]), "push B");

    // Machine A does not yet trust `laptop`, so pull must fail closed before trusting.
    let untrusted_pull = run_arlog(ws_a, &ks_a, &["sync", "pull"]);
    assert_eq!(
        untrusted_pull.status.code(),
        Some(3),
        "pulling untrusted peer must fail closed with integrity exit code 3: {}",
        String::from_utf8_lossy(&untrusted_pull.stderr)
    );

    // Trust `laptop` on Machine A and pull -> linear fast-forward.
    let laptop_pk = machine_pubkey(ws_b, &ks_b, "laptop");
    assert_ok(
        &run_arlog(
            ws_a,
            &ks_a,
            &["machine", "trust", "--id", "laptop", "--pubkey", &laptop_pk],
        ),
        "trust laptop on A",
    );
    let pull_a_json = assert_ok(
        &run_arlog(ws_a, &ks_a, &["sync", "pull", "--json"]),
        "pull A",
    );
    let pull_a_doc: Value = serde_json::from_str(&pull_a_json).expect("pull A JSON");
    assert_eq!(pull_a_doc["applied"], true);
    assert_ok(&run_arlog(ws_a, &ks_a, &["verify"]), "verify A after pull");
    let status_a = assert_ok(&run_arlog(ws_a, &ks_a, &["status", "--json"]), "status A");
    assert!(status_a.contains("Goal from laptop"));

    // Second pull on Machine A is an idempotent no-op.
    let pull_a2_json = assert_ok(
        &run_arlog(ws_a, &ks_a, &["sync", "pull", "--json"]),
        "idempotent pull A",
    );
    let pull_a2_doc: Value = serde_json::from_str(&pull_a2_json).expect("pull A2 JSON");
    assert_eq!(pull_a2_doc["applied"], false);
}

#[test]
fn o2_concurrent_offline_divergence_over_git_refs() {
    let (root, _bare, clones) = init_bare_and_clones(&["ws_a", "ws_b"]);
    let ws_a = &clones[0];
    let ws_b = &clones[1];
    let ks_a = root.path().join("ks_a");
    let ks_b = root.path().join("ks_b");

    // Bootstrap A & B and mutually trust both.
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "m init A",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["goal", "Common seq 1"]), "goal 1");
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A1");

    let token = export_recovery(ws_a, &ks_a);
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["key", "import-recovery", "--token", &token]),
        "import rec B",
    );
    assert_ok(&run_arlog(ws_b, &ks_b, &["sync", "pull"]), "pull B1");
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["machine", "init", "--id", "laptop"]),
        "m init B",
    );

    let laptop_pk = machine_pubkey(ws_b, &ks_b, "laptop");
    assert_ok(
        &run_arlog(
            ws_a,
            &ks_a,
            &["machine", "trust", "--id", "laptop", "--pubkey", &laptop_pk],
        ),
        "trust laptop",
    );

    // Concurrent offline divergence on `main` at seq 2.
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["goal", "Desktop divergent seq 2"]),
        "goal A2",
    );
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["goal", "Laptop divergent seq 2"]),
        "goal B2",
    );

    // Both push to independent per-machine refs without non-FF contention!
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A2");
    assert_ok(&run_arlog(ws_b, &ks_b, &["sync", "push"]), "push B2");

    // B pulls A -> auto-forks B's divergent tail.
    let pull_json = assert_ok(
        &run_arlog(ws_b, &ks_b, &["sync", "pull", "--json"]),
        "pull B diverge",
    );
    let doc: Value = serde_json::from_str(&pull_json).expect("pull JSON");
    assert_eq!(doc["applied"], true);
    let outcomes = doc["peers"][0]["outcomes"].as_array().expect("outcomes");
    let main_outcome = outcomes
        .iter()
        .find(|o| o["branch"] == "main")
        .expect("main outcome");
    assert_eq!(main_outcome["outcome"]["kind"], "auto_forked");
    let fork_branch = main_outcome["outcome"]["fork_branch"]
        .as_str()
        .expect("fork_branch");
    assert!(fork_branch.len() <= 64);

    assert_ok(&run_arlog(ws_b, &ks_b, &["verify"]), "verify main");
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["--branch", fork_branch, "verify"]),
        "verify auto-fork",
    );
    assert_ok(
        &run_arlog(
            ws_b,
            &ks_b,
            &["--branch", fork_branch, "goal", "Continue on fork"],
        ),
        "append on fork",
    );
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["--branch", fork_branch, "verify"]),
        "verify fork after append",
    );
}

#[test]
fn o3_sync_status_online_offline_json_and_credential_redaction() {
    assert_eq!(
        redact_remote_url("https://alice:ghp_secret123@github.com/org/repo.git"),
        "https://***@github.com/org/repo.git"
    );
    assert_eq!(
        redact_remote_url("https://user:p@ss@word@github.com/org/repo.git"),
        "https://***@github.com/org/repo.git"
    );
    assert_eq!(
        redact_remote_url("ssh://git:secret@git.example.com/repo.git"),
        "ssh://***@git.example.com/repo.git"
    );
    assert_eq!(
        redact_remote_url("user:pass@host.example.com:org/repo.git"),
        "***@host.example.com:org/repo.git"
    );
    assert_eq!(
        redact_remote_url("git@github.com:org/repo.git"),
        "git@github.com:org/repo.git"
    );

    let (root, _bare, clones) = init_bare_and_clones(&["ws_a", "ws_b"]);
    let ws_a = &clones[0];
    let ws_b = &clones[1];
    let ks_a = root.path().join("ks_a");
    let ks_b = root.path().join("ks_b");

    assert_ok(
        &run_arlog(ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "m init A",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["goal", "Status goal 1"]),
        "goal 1",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A1");

    // Online status on B before bootstrap shows `desktop` as `bootstrap` / `not_fetched`.
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    let st_boot_json = assert_ok(
        &run_arlog(ws_b, &ks_b, &["sync", "status", "--json"]),
        "status B bootstrap",
    );
    let st_boot: Value = serde_json::from_str(&st_boot_json).unwrap();
    assert_eq!(st_boot["refs"][0]["machine_id"], "desktop");
    assert_eq!(st_boot["refs"][0]["trust_status"], "bootstrap");
    assert_eq!(st_boot["refs"][0]["ref_state"], "not_fetched");

    // Bootstrap pull -> status becomes `active` / `synced`.
    let token = export_recovery(ws_a, &ks_a);
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["key", "import-recovery", "--token", &token]),
        "import rec",
    );
    assert_ok(&run_arlog(ws_b, &ks_b, &["sync", "pull"]), "pull B");
    let st_synced_json = assert_ok(
        &run_arlog(ws_b, &ks_b, &["sync", "status", "--json"]),
        "status B synced",
    );
    let st_synced: Value = serde_json::from_str(&st_synced_json).unwrap();
    assert_eq!(st_synced["refs"][0]["trust_status"], "active");
    assert_eq!(st_synced["refs"][0]["ref_state"], "synced");

    // Machine A pushes new event -> B's status shows `remote_updated`.
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["goal", "Status goal 2"]),
        "goal 2",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A2");
    let st_upd_json = assert_ok(
        &run_arlog(ws_b, &ks_b, &["sync", "status", "--json"]),
        "status B updated",
    );
    let st_upd: Value = serde_json::from_str(&st_upd_json).unwrap();
    assert_eq!(st_upd["refs"][0]["ref_state"], "remote_updated");

    // Offline mode works even when remote points to a credentialed unreachable URL, and redacts credentials!
    assert_ok(
        &run_git(
            ws_b,
            &[
                "remote",
                "add",
                "credtest",
                "https://alice:SUPER_SECRET_TOKEN@127.0.0.1:1/repo.git",
            ],
        ),
        "add credtest remote",
    );
    let st_off_text = assert_ok(
        &run_arlog(
            ws_b,
            &ks_b,
            &["sync", "status", "--remote", "credtest", "--offline"],
        ),
        "status offline credtest",
    );
    assert!(st_off_text.contains("https://***@127.0.0.1:1/repo.git"));
    assert!(!st_off_text.contains("SUPER_SECRET_TOKEN"));
}

#[test]
fn o4_sync_pull_dry_run_zero_mutations() {
    let (root, _bare, clones) = init_bare_and_clones(&["ws_a", "ws_b"]);
    let ws_a = &clones[0];
    let ws_b = &clones[1];
    let ks_a = root.path().join("ks_a");
    let ks_b = root.path().join("ks_b");

    assert_ok(
        &run_arlog(ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "m init A",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["goal", "Dry run seq 1"]),
        "goal 1",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A1");

    let token = export_recovery(ws_a, &ks_a);
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["key", "import-recovery", "--token", &token]),
        "import rec",
    );
    assert_ok(&run_arlog(ws_b, &ks_b, &["sync", "pull"]), "pull B1");

    let ws_id = workspace_id_of(ws_b, &ks_b);
    let tracking_ref = format!("refs/arlog/remotes/origin/{ws_id}/machines/desktop");
    let oid_before = assert_ok(
        &run_git(ws_b, &["rev-parse", &tracking_ref]),
        "tracking before",
    );

    // Push a second event on A, then dry-run pull on B.
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["goal", "Dry run seq 2"]),
        "goal 2",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A2");

    let dry_json = assert_ok(
        &run_arlog(ws_b, &ks_b, &["sync", "pull", "--dry-run", "--json"]),
        "dry-run pull",
    );
    let dry_doc: Value = serde_json::from_str(&dry_json).unwrap();
    assert_eq!(dry_doc["dry_run"], true);
    assert_eq!(dry_doc["applied"], false);
    assert_eq!(
        dry_doc["peers"][0]["outcomes"][0]["outcome"]["kind"],
        "fast_forward"
    );

    // Neither `.arlog/` nor local tracking ref changed!
    let status_b = assert_ok(&run_arlog(ws_b, &ks_b, &["status", "--json"]), "status B");
    assert!(!status_b.contains("Dry run seq 2"));
    let oid_after = assert_ok(
        &run_git(ws_b, &["rev-parse", &tracking_ref]),
        "tracking after",
    );
    assert_eq!(oid_before, oid_after);
}

#[test]
fn o5_adversarial_validation_tree_spoofing_oversize_timeout_and_batch_revocation() {
    // 1. Domain validation of remote names, timeouts, and ref formatting/parsing.
    assert!(validate_git_remote_name("--upload-pack=sh").is_err());
    assert!(validate_git_remote_name("ext::sh").is_err());
    assert!(validate_git_remote_name("../evil").is_err());
    assert!(validate_git_remote_name("origin/sub").is_err());
    assert!(validate_git_remote_name("origin").is_ok());
    assert!(validate_sync_timeout_secs(0).is_err());
    assert!(validate_sync_timeout_secs(61).is_err());
    assert!(validate_sync_timeout_secs(60).is_ok());
    assert!(parse_machine_sync_ref("refs/arlog/not-ulid/machines/desktop").is_none());
    assert!(parse_machine_sync_ref("refs/heads/main").is_none());

    let (root, bare, clones) = init_bare_and_clones(&["ws_a", "ws_b", "ws_c"]);
    let ws_a = &clones[0];
    let ws_b = &clones[1];
    let ws_c = &clones[2];
    let ks_a = root.path().join("ks_a");
    let ks_b = root.path().join("ks_b");
    let ks_c = root.path().join("ks_c");

    // Hostile CLI remote and timeout flags fail with usage exit code 2.
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    let bad_remote = run_arlog(
        ws_a,
        &ks_a,
        &["sync", "status", "--remote", "--upload-pack=x"],
    );
    assert_eq!(bad_remote.status.code(), Some(2));
    let bad_remote2 = run_arlog(ws_a, &ks_a, &["sync", "push", "--remote", "ext::sh"]);
    assert_eq!(bad_remote2.status.code(), Some(2));
    let bad_timeout = run_arlog(ws_a, &ks_a, &["sync", "push", "--timeout", "61"]);
    assert_eq!(bad_timeout.status.code(), Some(2));

    // Set up A (`desktop`), B (`laptop`), and C (`devbox`).
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "m init A",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["goal", "Base goal"]), "goal 1");
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A1");
    let ws_id = workspace_id_of(ws_a, &ks_a);
    let token = export_recovery(ws_a, &ks_a);

    for (ws, ks, mid) in [(ws_b, &ks_b, "laptop"), (ws_c, &ks_c, "devbox")] {
        assert_ok(&run_arlog(ws, ks, &["init", "--no-mcp-json"]), "init peer");
        assert_ok(
            &run_arlog(ws, ks, &["key", "import-recovery", "--token", &token]),
            "import rec",
        );
        assert_ok(&run_arlog(ws, ks, &["sync", "pull"]), "pull bootstrap");
        assert_ok(
            &run_arlog(ws, ks, &["machine", "init", "--id", mid]),
            "m init peer",
        );
    }
    let pk_b = machine_pubkey(ws_b, &ks_b, "laptop");
    let pk_c = machine_pubkey(ws_c, &ks_c, "devbox");
    assert_ok(
        &run_arlog(
            ws_a,
            &ks_a,
            &["machine", "trust", "--id", "laptop", "--pubkey", &pk_b],
        ),
        "A trust B",
    );
    assert_ok(
        &run_arlog(
            ws_a,
            &ks_a,
            &["machine", "trust", "--id", "devbox", "--pubkey", &pk_c],
        ),
        "A trust C",
    );
    assert_ok(
        &run_arlog(
            ws_b,
            &ks_b,
            &["machine", "trust", "--id", "devbox", "--pubkey", &pk_c],
        ),
        "B trust C",
    );

    // 2. Oversized remote blob rejected BEFORE reading via `with_max_bundle_bytes(64)`.
    let small_cap_transport = GitRefSyncTransport::new(ws_b, "origin", 30)
        .unwrap()
        .with_max_bundle_bytes(64);
    let refs = small_cap_transport.list_remote_refs(Some(&ws_id)).unwrap();
    let oversize_err = small_cap_transport.fetch_bundle(&refs[0]).unwrap_err();
    assert!(
        matches!(
            oversize_err,
            ArlogError::PayloadLimitExceeded { max_bytes: 64, .. }
        ),
        "expected PayloadLimitExceeded, got {oversize_err:?}"
    );

    // 3. Cross-machine ref spoofing: copy desktop's valid commit onto `machines/devbox`.
    let desktop_ref = format_machine_sync_ref(&ws_id, "desktop").unwrap();
    let devbox_ref = format_machine_sync_ref(&ws_id, "devbox").unwrap();
    let desktop_oid = assert_ok(&run_git(&bare, &["rev-parse", &desktop_ref]), "desktop oid")
        .trim()
        .to_owned();
    assert_ok(
        &run_git(&bare, &["update-ref", &devbox_ref, &desktop_oid]),
        "spoof devbox ref",
    );
    let spoof_out = run_arlog(ws_b, &ks_b, &["sync", "pull", "--machine", "devbox"]);
    assert!(!spoof_out.status.success());
    assert!(
        String::from_utf8_lossy(&spoof_out.stderr).contains("ref spoofing rejected"),
        "expected ref spoofing rejection, got: {}",
        String::from_utf8_lossy(&spoof_out.stderr)
    );

    // 4. Malformed remote tree (extra file + symlink) fails closed with SyncBundleInvalid.
    let blob_a = assert_ok(
        &run_git(
            &bare,
            &["rev-parse", &format!("{desktop_oid}:bundle.arlog")],
        ),
        "blob oid",
    )
    .trim()
    .to_owned();
    let bad_tree_input =
        format!("100644 blob {blob_a}\tbundle.arlog\n100644 blob {blob_a}\tevil.txt\n");
    let mut mktree = Command::new("git")
        .current_dir(&bare)
        .args(["mktree"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    mktree
        .stdin
        .as_mut()
        .unwrap()
        .write_all(bad_tree_input.as_bytes())
        .unwrap();
    let bad_tree_out = mktree.wait_with_output().unwrap();
    let bad_tree_oid = String::from_utf8_lossy(&bad_tree_out.stdout)
        .trim()
        .to_owned();
    let bad_commit_oid = assert_ok(
        &run_git(&bare, &["commit-tree", &bad_tree_oid, "-m", "bad"]),
        "bad commit",
    )
    .trim()
    .to_owned();
    assert_ok(
        &run_git(&bare, &["update-ref", &devbox_ref, &bad_commit_oid]),
        "install bad tree ref",
    );
    let bad_tree_pull = run_arlog(ws_b, &ks_b, &["sync", "pull", "--machine", "devbox"]);
    assert!(!bad_tree_pull.status.success());
    assert!(
        String::from_utf8_lossy(&bad_tree_pull.stderr).contains("unexpected extra entries"),
        "expected strict tree check failure, got: {}",
        String::from_utf8_lossy(&bad_tree_pull.stderr)
    );

    // 5. Multi-peer batch revocation: C pushes a legitimate bundle, THEN A revokes C and pushes.
    //    When B pulls ALL peers, batch revocation must fail closed with ZERO partial `.arlog/` writes!
    assert_ok(
        &run_arlog(ws_c, &ks_c, &["goal", "Devbox event before revoke"]),
        "goal C",
    );
    assert_ok(&run_arlog(ws_c, &ks_c, &["sync", "push"]), "push C");
    assert_ok(
        &run_arlog(
            ws_a,
            &ks_a,
            &[
                "machine",
                "revoke",
                "--id",
                "devbox",
                "--reason",
                "Lost laptop",
            ],
        ),
        "revoke C on A",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["goal", "Desktop post-revoke goal"]),
        "goal A post-revoke",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["sync", "push"]),
        "push A post-revoke",
    );

    let batch_fail = run_arlog(ws_b, &ks_b, &["sync", "pull"]);
    assert_eq!(
        batch_fail.status.code(),
        Some(3),
        "multi-peer pull including a newly revoked peer must fail closed: {}",
        String::from_utf8_lossy(&batch_fail.stderr)
    );
    // Verify ZERO partial writes happened on B!
    let status_b_unchanged = assert_ok(&run_arlog(ws_b, &ks_b, &["status", "--json"]), "status B");
    assert!(!status_b_unchanged.contains("Desktop post-revoke goal"));
    assert!(!status_b_unchanged.contains("Devbox event before revoke"));

    // Pulling strictly `--machine desktop` succeeds cleanly and imports the revocation!
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["sync", "pull", "--machine", "desktop"]),
        "targeted pull desktop",
    );
    let status_b_after = assert_ok(
        &run_arlog(ws_b, &ks_b, &["status", "--json"]),
        "status B after",
    );
    assert!(status_b_after.contains("Desktop post-revoke goal"));

    // 6. Timeout & process-group kill on hung git binary (Unix).
    #[cfg(unix)]
    {
        let fake_git = root.path().join("fake-git.sh");
        write_exec_script_unix(
            &fake_git,
            "#!/bin/sh\nif [ \"$1\" = \"rev-parse\" ]; then echo .git; exit 0; fi\nif [ \"$1\" = \"remote\" ]; then echo /tmp/fake; exit 0; fi\nsleep 30 &\nsleep 30\n",
        );

        let transport = GitRefSyncTransport::new(ws_a, "origin", 1)
            .unwrap()
            .with_git_bin(fake_git.to_str().unwrap());
        let started = Instant::now();
        let err = transport.list_remote_refs(None).unwrap_err();
        assert!(
            matches!(
                err,
                ArlogError::SyncTimeout {
                    timeout_secs: 1,
                    ..
                }
            ),
            "expected SyncTimeout, got {err:?}"
        );
        assert!(
            started.elapsed().as_secs() < 5,
            "timed-out git process group must terminate promptly"
        );
    }
}

#[test]
fn o6_v2_0_release_version_and_skill_budgets() {
    let out = arlog_bin()
        .arg("--version")
        .output()
        .expect("arlog --version");
    let ver = assert_ok(&out, "arlog --version");
    assert_eq!(ver.trim(), format!("arlog {}", env!("CARGO_PKG_VERSION")));

    assert!(EMBEDDED_ARLOG_OPS_SKILL.len() <= MAX_EMBEDDED_CORE_SKILL_BYTES);
    assert!(EMBEDDED_ARLOG_CLI_REF.len() <= MAX_EMBEDDED_CLI_REF_BYTES);
    assert!(MCP_INITIALIZE_INSTRUCTIONS.len() <= MAX_MCP_INSTRUCTIONS_BYTES);
    assert!(MCP_READ_ONLY_INSTRUCTIONS.len() <= MAX_MCP_INSTRUCTIONS_BYTES);

    assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog sync push"));
    assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog sync pull"));
    assert!(EMBEDDED_ARLOG_OPS_SKILL.contains("arlog machine init"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog sync push"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog sync pull"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog sync status"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog sync export"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog sync import"));
    assert!(EMBEDDED_ARLOG_CLI_REF.contains("arlog key export-recovery"));
}

fn write_bare_tree_commit(bare: &Path, tree_spec: &str, parent: Option<&str>) -> String {
    use std::io::Write;
    let mut mktree = Command::new("git")
        .current_dir(bare)
        .args(["mktree"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    mktree
        .stdin
        .as_mut()
        .unwrap()
        .write_all(tree_spec.as_bytes())
        .unwrap();
    let tree_out = mktree.wait_with_output().unwrap();
    assert!(tree_out.status.success());
    let tree_oid = String::from_utf8_lossy(&tree_out.stdout).trim().to_owned();

    let mut args = vec!["commit-tree", &tree_oid, "-m", "crafted"];
    if let Some(p) = parent {
        args.push("-p");
        args.push(p);
    }
    assert_ok(&run_git(bare, &args), "commit-tree crafted")
        .trim()
        .to_owned()
}

#[test]
fn rt_high1_transitive_revoked_machine_event_smuggling_blocked() {
    let (root, bare, clones) = init_bare_and_clones(&["ws_a", "ws_b", "ws_c", "ws_d"]);
    let (ws_a, ws_b, ws_c, ws_d) = (&clones[0], &clones[1], &clones[2], &clones[3]);
    let ks_a = root.path().join("ks_a");
    let ks_b = root.path().join("ks_b");
    let ks_c = root.path().join("ks_c");
    let ks_d = root.path().join("ks_d");

    // Initialize A (`desktop`), push base state, bootstrap B (`laptop`), C (`compromised`), D (`peer1`).
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "m init A",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["goal", "Common base"]), "goal 1");
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A1");
    let ws_id = workspace_id_of(ws_a, &ks_a);
    let token = export_recovery(ws_a, &ks_a);

    for (ws, ks, mid) in [
        (ws_b, &ks_b, "laptop"),
        (ws_c, &ks_c, "compromised"),
        (ws_d, &ks_d, "peer1"),
    ] {
        assert_ok(&run_arlog(ws, ks, &["init", "--no-mcp-json"]), "init peer");
        assert_ok(
            &run_arlog(ws, ks, &["key", "import-recovery", "--token", &token]),
            "import rec",
        );
        assert_ok(&run_arlog(ws, ks, &["sync", "pull"]), "pull bootstrap");
        assert_ok(
            &run_arlog(ws, ks, &["machine", "init", "--id", mid]),
            "m init peer",
        );
    }

    let pk_b = machine_pubkey(ws_b, &ks_b, "laptop");
    let pk_c = machine_pubkey(ws_c, &ks_c, "compromised");
    let pk_d = machine_pubkey(ws_d, &ks_d, "peer1");
    for (ws, ks) in [(ws_a, &ks_a), (ws_b, &ks_b), (ws_d, &ks_d)] {
        let _ = run_arlog(
            ws,
            ks,
            &["machine", "trust", "--id", "laptop", "--pubkey", &pk_b],
        );
        let _ = run_arlog(
            ws,
            ks,
            &["machine", "trust", "--id", "compromised", "--pubkey", &pk_c],
        );
        let _ = run_arlog(
            ws,
            ks,
            &["machine", "trust", "--id", "peer1", "--pubkey", &pk_d],
        );
    }

    // Compromised machine creates a branch event, pushes; active `peer1` pulls it and pushes at t1.
    assert_ok(
        &run_arlog(ws_c, &ks_c, &["fork", "--at", "1", "--name", "feat"]),
        "fork C",
    );
    assert_ok(
        &run_arlog(
            ws_c,
            &ks_c,
            &[
                "--branch",
                "feat",
                "goal",
                "Smuggled event from compromised",
            ],
        ),
        "goal C",
    );
    assert_ok(&run_arlog(ws_c, &ks_c, &["sync", "push"]), "push C");
    assert_ok(
        &run_arlog(ws_d, &ks_d, &["sync", "pull", "--machine", "compromised"]),
        "D pull C",
    );
    assert_ok(
        &run_arlog(ws_d, &ks_d, &["sync", "push"]),
        "push D carrying C event",
    );

    // Delete `compromised`'s own ref from remote so ONLY active `desktop` and active `peer1` remain.
    let comp_ref = format_machine_sync_ref(&ws_id, "compromised").unwrap();
    assert_ok(
        &run_git(&bare, &["update-ref", "-d", &comp_ref]),
        "delete compromised ref",
    );

    // Ensure desktop's bundle timestamp is strictly >= peer1's, revoke `compromised`, and push.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    assert_ok(
        &run_arlog(
            ws_a,
            &ks_a,
            &[
                "machine",
                "revoke",
                "--id",
                "compromised",
                "--reason",
                "Key stolen",
            ],
        ),
        "A revoke compromised",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["goal", "Desktop post-revoke"]),
        "goal A",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A revoke");

    // B pulls BOTH active peers (`peer1` + `desktop`): must fail closed blocking smuggled event!
    let pull_out = run_arlog(ws_b, &ks_b, &["sync", "pull"]);
    assert_eq!(
        pull_out.status.code(),
        Some(3),
        "transitive revoked-machine event smuggling must fail closed with exit 3:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&pull_out.stdout),
        String::from_utf8_lossy(&pull_out.stderr)
    );
    // Zero partial mutations on B!
    let status_b = assert_ok(&run_arlog(ws_b, &ks_b, &["status", "--json"]), "status B");
    assert!(!status_b.contains("Desktop post-revoke"));
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["verify"]),
        "B remains clean and verifiable",
    );
}

#[test]
fn rt_high2_multi_plan_batch_commit_rollback_restores_head_machines_and_branches() {
    let dir = TempDir::new().unwrap();
    let store = FileStore::new(dir.path(), Blake3Hasher, SystemClock::new());
    store.init().unwrap();
    let (orig_session, orig_branch) = store.active_session_and_branch().unwrap();
    let orig_head_bytes = fs::read(dir.path().join(".arlog/HEAD")).unwrap();
    assert!(!dir.path().join(".arlog/machines.json").exists());

    let ws_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned();
    let new_session = "2026-12-09-999".to_owned();
    let new_branch_meta = BranchMeta {
        session_id: new_session.clone(),
        parent_session: Some(orig_session.clone()),
        branch: orig_branch.clone(),
        parent_branch: None,
        fork_seq: None,
        anchor_hash: GENESIS_HASH.to_owned(),
        relocated_from_branch: None,
        relocated_through_seq: None,
    };
    let new_branch_state = SessionState::new_session_root(
        new_session.clone(),
        orig_branch.clone(),
        Some(orig_session.clone()),
    );
    let plan0 = SyncPlan {
        merged_registry: MachineRegistry::new(ws_id.clone()),
        registry_changed: true,
        machines_changed: 1,
        new_head: Some(SyncHeadPointer {
            session_id: new_session.clone(),
            default_branch: orig_branch.clone(),
        }),
        new_branches: vec![PlannedBranchWrite {
            session_id: new_session.clone(),
            branch: orig_branch.clone(),
            meta: new_branch_meta.clone(),
            local_events: Vec::new(),
            rebuilt_state: new_branch_state.clone(),
        }],
        fast_forwards: Vec::new(),
        replaced_branches: Vec::new(),
        reparented_branches: Vec::new(),
        outcomes: Vec::new(),
    };
    // Plan 1 deliberately collides with Plan 0's newly created branch to force mid-batch failure.
    let plan1 = SyncPlan {
        merged_registry: MachineRegistry::new(ws_id),
        registry_changed: false,
        machines_changed: 0,
        new_head: None,
        new_branches: vec![PlannedBranchWrite {
            session_id: new_session.clone(),
            branch: orig_branch.clone(),
            meta: new_branch_meta,
            local_events: Vec::new(),
            rebuilt_state: new_branch_state,
        }],
        fast_forwards: Vec::new(),
        replaced_branches: Vec::new(),
        reparented_branches: Vec::new(),
        outcomes: Vec::new(),
    };

    let err = store
        .execute_sync_import_batch(false, |_local| Ok((vec![plan0, plan1], ())))
        .unwrap_err();
    assert!(
        matches!(err, ArlogError::BranchAlreadyExists { .. }),
        "expected BranchAlreadyExists on plan1, got {err:?}"
    );

    // Verify Plan 0's HEAD, machines.json, and new branch were ALL rolled back cleanly!
    assert_eq!(
        fs::read(dir.path().join(".arlog/HEAD")).unwrap(),
        orig_head_bytes
    );
    assert!(
        !dir.path().join(".arlog/machines.json").exists(),
        "machines.json must be removed on batch rollback"
    );
    assert!(
        !dir.path()
            .join(".arlog/sessions")
            .join(&new_session)
            .join("branches")
            .join(&orig_branch)
            .exists(),
        "newly created branch from plan0 must be removed on batch rollback"
    );
}

#[cfg(unix)]
fn write_exec_script_unix(path: &Path, body: &str) {
    use std::io::Write;
    use std::process::Stdio;
    let mut child = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .expect("spawn sh to write script");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(body.as_bytes())
        .expect("write script body");
    let status = child.wait().expect("wait sh");
    assert!(status.success(), "failed to write executable script");
}

#[cfg(unix)]
#[test]
fn rt_high3_cumulative_wall_clock_timeout_across_multi_peer_pull() {
    let (root, _bare, clones) = init_bare_and_clones(&["ws_a"]);
    let ws_a = &clones[0];
    let ws_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV";

    // Wrapper git script that succeeds fast on rev-parse/remote/init/ls-remote, then stalls 1s on fetch.
    let slow_git = root.path().join("slow-git.sh");
    let script = format!(
        "#!/bin/sh\nfor arg in \"$@\"; do\n  if [ \"$arg\" = \"fetch\" ]; then sleep 2; exit 0; fi\n  if [ \"$arg\" = \"ls-remote\" ]; then\n    echo \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\trefs/arlog/{ws_id}/machines/m1\"\n    echo \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\trefs/arlog/{ws_id}/machines/m2\"\n    echo \"cccccccccccccccccccccccccccccccccccccccc\trefs/arlog/{ws_id}/machines/m3\"\n    exit 0\n  fi\ndone\nexec git \"$@\"\n"
    );
    write_exec_script_unix(&slow_git, &script);

    let transport = GitRefSyncTransport::new(ws_a, "origin", 2)
        .unwrap()
        .with_git_bin(slow_git.to_str().unwrap());
    let started = Instant::now();
    let refs = transport.list_remote_refs(Some(ws_id)).unwrap();
    assert_eq!(refs.len(), 3);

    let mut timed_out = false;
    for rref in &refs {
        match transport.fetch_bundle(rref) {
            Err(ArlogError::SyncTimeout {
                timeout_secs: 2, ..
            }) => {
                timed_out = true;
                break;
            }
            Err(_) => {}
            Ok(_) => {}
        }
    }
    assert!(
        timed_out,
        "cumulative wall-clock deadline must trigger SyncTimeout"
    );
    assert!(
        started.elapsed().as_secs() < 5,
        "cumulative timeout across 3 slow peers must abort promptly (elapsed: {:?})",
        started.elapsed()
    );
}

#[test]
fn rt_high4_online_credentialed_remote_error_redacts_secrets_and_ansi() {
    let sample = "fatal: could not read Password for 'https://ghp_SUPER_SECRET_123@github.com/org/repo.git': terminal prompts disabled";
    let redacted = redact_credentials_in_text(sample);
    assert!(!redacted.contains("ghp_SUPER_SECRET_123"));
    assert!(redacted.contains("'https://***@github.com/org/repo.git':"));

    let (root, _bare, clones) = init_bare_and_clones(&["ws_a"]);
    let ws_a = &clones[0];
    let ks_a = root.path().join("ks_a");
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_git(
            ws_a,
            &[
                "remote",
                "add",
                "crederr",
                "https://alice:SUPER_SECRET_TOKEN_99@127.0.0.1:1/repo.git",
            ],
        ),
        "add crederr remote",
    );

    let out = run_arlog(ws_a, &ks_a, &["sync", "status", "--remote", "crederr"]);
    assert!(!out.status.success());
    let err_txt = String::from_utf8_lossy(&out.stderr);
    assert!(
        !err_txt.contains("SUPER_SECRET_TOKEN_99"),
        "online git stderr must NEVER leak embedded remote credentials: {err_txt}"
    );
}

#[test]
fn rt_high5_non_orphan_remote_commit_rejected_without_shallow_pollution() {
    let (root, bare, clones) = init_bare_and_clones(&["ws_a", "ws_b"]);
    let (ws_a, ws_b) = (&clones[0], &clones[1]);
    let ks_a = root.path().join("ks_a");
    let ks_b = root.path().join("ks_b");

    assert_ok(
        &run_arlog(ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "m init A",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["goal", "Goal 1"]), "goal 1");
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A");
    let ws_id = workspace_id_of(ws_a, &ks_a);
    let token = export_recovery(ws_a, &ks_a);

    assert_ok(
        &run_arlog(ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["key", "import-recovery", "--token", &token]),
        "import rec",
    );

    // Replace desktop's orphan commit on bare remote with a 2-commit parent->child chain!
    let desktop_ref = format_machine_sync_ref(&ws_id, "desktop").unwrap();
    let parent_oid = assert_ok(&run_git(&bare, &["rev-parse", &desktop_ref]), "parent oid")
        .trim()
        .to_owned();
    let blob_oid = assert_ok(
        &run_git(&bare, &["rev-parse", &format!("{parent_oid}:bundle.arlog")]),
        "blob oid",
    )
    .trim()
    .to_owned();
    let child_oid = write_bare_tree_commit(
        &bare,
        &format!("100644 blob {blob_oid}\tbundle.arlog\n"),
        Some(&parent_oid),
    );
    assert_ok(
        &run_git(&bare, &["update-ref", &desktop_ref, &child_oid]),
        "set non-orphan ref",
    );

    let dry_out = run_arlog(ws_b, &ks_b, &["sync", "pull", "--dry-run"]);
    assert!(!dry_out.status.success());
    assert!(
        String::from_utf8_lossy(&dry_out.stderr).contains("orphan commit"),
        "expected non-orphan rejection, got: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );

    let pull_out = run_arlog(ws_b, &ks_b, &["sync", "pull"]);
    assert!(!pull_out.status.success());

    // Live repository MUST NOT become shallow and MUST NOT leak refs/arlog/tmp/*!
    let is_shallow = assert_ok(
        &run_git(ws_b, &["rev-parse", "--is-shallow-repository"]),
        "is-shallow",
    );
    assert_eq!(
        is_shallow.trim(),
        "false",
        "live repo must never become shallow"
    );
    assert!(!ws_b.join(".git/shallow").exists());
    let tmp_refs = assert_ok(
        &run_git(ws_b, &["for-each-ref", "refs/arlog/tmp/"]),
        "tmp refs",
    );
    assert!(tmp_refs.trim().is_empty());
}

#[test]
fn rt_tree_smuggling_ext_protocol_and_ref_flood_blocked() {
    let (root, bare, clones) = init_bare_and_clones(&["ws_a", "ws_b"]);
    let (ws_a, ws_b) = (&clones[0], &clones[1]);
    let ks_a = root.path().join("ks_a");
    let ks_b = root.path().join("ks_b");

    assert_ok(
        &run_arlog(ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "m init A",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["goal", "Goal 1"]), "goal 1");
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A");
    let ws_id = workspace_id_of(ws_a, &ks_a);
    let token = export_recovery(ws_a, &ks_a);

    assert_ok(
        &run_arlog(ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["key", "import-recovery", "--token", &token]),
        "import rec",
    );

    // 1. Runtime `ext::` protocol remote URL blocked before git executes it.
    let marker = root.path().join("ext_pwned");
    let ext_url = format!("ext::sh -c 'touch {}'", marker.display());
    assert_ok(
        &run_git(ws_b, &["remote", "add", "evil", &ext_url]),
        "add ext remote",
    );
    let ext_out = run_arlog(ws_b, &ks_b, &["sync", "status", "--remote", "evil"]);
    assert!(!ext_out.status.success());
    assert!(!marker.exists(), "ext:: transport must NEVER execute");

    // 2. Tree smuggling variants: symlink (120000), executable (100755), wrong name, empty tree.
    let desktop_ref = format_machine_sync_ref(&ws_id, "desktop").unwrap();
    let good_oid = assert_ok(&run_git(&bare, &["rev-parse", &desktop_ref]), "good oid")
        .trim()
        .to_owned();
    let blob_oid = assert_ok(
        &run_git(&bare, &["rev-parse", &format!("{good_oid}:bundle.arlog")]),
        "blob oid",
    )
    .trim()
    .to_owned();

    let transport = GitRefSyncTransport::new(ws_b, "origin", 30).unwrap();
    for (label, tree_spec) in [
        ("symlink", format!("120000 blob {blob_oid}\tbundle.arlog\n")),
        (
            "executable",
            format!("100755 blob {blob_oid}\tbundle.arlog\n"),
        ),
        ("wrong_name", format!("100644 blob {blob_oid}\tother.bin\n")),
        ("empty_tree", String::new()),
    ] {
        let bad_oid = write_bare_tree_commit(&bare, &tree_spec, None);
        assert_ok(
            &run_git(&bare, &["update-ref", &desktop_ref, &bad_oid]),
            "set bad tree",
        );
        let refs = transport.list_remote_refs(Some(&ws_id)).unwrap();
        let err = transport.fetch_bundle(&refs[0]).unwrap_err();
        assert!(
            matches!(err, ArlogError::SyncBundleInvalid { .. }),
            "tree smuggling variant `{label}` must fail with SyncBundleInvalid, got {err:?}"
        );
    }

    // 3. Remote ref flood (> MAX_SYNC_REMOTE_REFS = 64) fails closed cleanly.
    for i in 0..65 {
        let r = format_machine_sync_ref(&ws_id, &format!("flood-{i:02}")).unwrap();
        assert_ok(&run_git(&bare, &["update-ref", &r, &good_oid]), "flood ref");
    }
    let flood_err = transport.list_remote_refs(Some(&ws_id)).unwrap_err();
    assert!(
        matches!(flood_err, ArlogError::SyncTransportFailed { .. }),
        "ref flood (> 64 refs) must fail closed, got {flood_err:?}"
    );
}

#[test]
fn rt_medium1_pre_fetch_missing_key_multi_workspace_and_multi_peer_convergence() {
    let (root, bare, clones) = init_bare_and_clones(&["ws_1", "ws_a", "ws_b", "ws_c"]);
    let (ws_1, ws_a, ws_b, ws_c) = (&clones[0], &clones[1], &clones[2], &clones[3]);
    let ks_1 = root.path().join("ks_1");
    let ks_a = root.path().join("ks_a");
    let ks_b = root.path().join("ks_b");
    let ks_c = root.path().join("ks_c");

    // Push a completely unrelated Workspace 1 to the same bare remote.
    assert_ok(
        &run_arlog(ws_1, &ks_1, &["init", "--no-mcp-json"]),
        "init ws1",
    );
    assert_ok(
        &run_arlog(ws_1, &ks_1, &["machine", "init", "--id", "other-ws"]),
        "m init ws1",
    );
    assert_ok(
        &run_arlog(ws_1, &ks_1, &["goal", "Other workspace"]),
        "goal ws1",
    );
    assert_ok(&run_arlog(ws_1, &ks_1, &["sync", "push"]), "push ws1");

    // Push Workspace 2 from A (`desktop`).
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["init", "--no-mcp-json"]),
        "init A",
    );
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["machine", "init", "--id", "desktop"]),
        "m init A",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["goal", "WS2 base"]), "goal A");
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A");
    let ws2_id = workspace_id_of(ws_a, &ks_a);
    let token = export_recovery(ws_a, &ks_a);

    // Fresh Machine B without any key fails closed pre-fetch.
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["init", "--no-mcp-json"]),
        "init B",
    );
    let no_key_out = run_arlog(ws_b, &ks_b, &["sync", "pull", "--workspace-id", &ws2_id]);
    assert!(!no_key_out.status.success());
    assert!(
        String::from_utf8_lossy(&no_key_out.stderr).contains("not found in keystore"),
        "missing workspace key must fail pre-fetch: {}",
        String::from_utf8_lossy(&no_key_out.stderr)
    );

    // Import ONLY Workspace 2's key on B -> auto-discovery selects WS2 cleanly among 2 remote workspaces!
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["key", "import-recovery", "--token", &token]),
        "import rec B",
    );
    let auto_pull_json = assert_ok(
        &run_arlog(ws_b, &ks_b, &["sync", "pull", "--json"]),
        "multi-workspace auto-discover pull",
    );
    let auto_doc: Value = serde_json::from_str(&auto_pull_json).unwrap();
    assert_eq!(auto_doc["workspace_id"], ws2_id);
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["machine", "init", "--id", "laptop"]),
        "m init B",
    );

    // Bootstrap C (`devbox`) on WS2, mutually trust A/B/C, push independent branches from A and C,
    // and verify healthy 2-peer convergence in a single pull on B!
    assert_ok(
        &run_arlog(ws_c, &ks_c, &["init", "--no-mcp-json"]),
        "init C",
    );
    assert_ok(
        &run_arlog(ws_c, &ks_c, &["key", "import-recovery", "--token", &token]),
        "import rec C",
    );
    assert_ok(&run_arlog(ws_c, &ks_c, &["sync", "pull"]), "pull C");
    assert_ok(
        &run_arlog(ws_c, &ks_c, &["machine", "init", "--id", "devbox"]),
        "m init C",
    );
    let pk_c = machine_pubkey(ws_c, &ks_c, "devbox");
    assert_ok(
        &run_arlog(
            ws_b,
            &ks_b,
            &["machine", "trust", "--id", "devbox", "--pubkey", &pk_c],
        ),
        "B trust C",
    );

    assert_ok(
        &run_arlog(ws_a, &ks_a, &["goal", "Desktop seq 2"]),
        "goal A2",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A2");
    assert_ok(
        &run_arlog(ws_c, &ks_c, &["fork", "--at", "1", "--name", "devbox-work"]),
        "fork C",
    );
    assert_ok(
        &run_arlog(
            ws_c,
            &ks_c,
            &["--branch", "devbox-work", "goal", "Devbox branch goal"],
        ),
        "goal C",
    );
    assert_ok(&run_arlog(ws_c, &ks_c, &["sync", "push"]), "push C2");

    let conv_json = assert_ok(
        &run_arlog(ws_b, &ks_b, &["sync", "pull", "--json"]),
        "2-peer pull B",
    );
    let conv_doc: Value = serde_json::from_str(&conv_json).unwrap();
    assert_eq!(conv_doc["applied"], true);
    assert_eq!(conv_doc["peers"].as_array().unwrap().len(), 2);
    assert_ok(&run_arlog(ws_b, &ks_b, &["verify"]), "verify main");
    assert_ok(
        &run_arlog(ws_b, &ks_b, &["--branch", "devbox-work", "verify"]),
        "verify devbox-work",
    );

    // Now push valid A3 and tamper 1 byte of C's remote bundle -> 2-peer pull must abort atomically
    // with ZERO partial writes from A3!
    assert_ok(
        &run_arlog(ws_a, &ks_a, &["goal", "Desktop seq 3 must not leak"]),
        "goal A3",
    );
    assert_ok(&run_arlog(ws_a, &ks_a, &["sync", "push"]), "push A3");
    let devbox_ref = format_machine_sync_ref(&ws2_id, "devbox").unwrap();
    let mut c_blob = run_git(
        &bare,
        &["cat-file", "blob", &format!("{devbox_ref}:bundle.arlog")],
    )
    .stdout;
    let last = c_blob.len() - 1;
    c_blob[last] ^= 0xFF;
    let mut ho = Command::new("git")
        .current_dir(&bare)
        .args(["hash-object", "-w", "--stdin"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    ho.stdin.as_mut().unwrap().write_all(&c_blob).unwrap();
    let tampered_blob_oid = String::from_utf8_lossy(&ho.wait_with_output().unwrap().stdout)
        .trim()
        .to_owned();
    let tampered_commit = write_bare_tree_commit(
        &bare,
        &format!("100644 blob {tampered_blob_oid}\tbundle.arlog\n"),
        None,
    );
    assert_ok(
        &run_git(&bare, &["update-ref", &devbox_ref, &tampered_commit]),
        "install tampered C",
    );

    let fail_pull = run_arlog(ws_b, &ks_b, &["sync", "pull"]);
    assert_eq!(fail_pull.status.code(), Some(3));
    let status_b = assert_ok(&run_arlog(ws_b, &ks_b, &["status", "--json"]), "status B");
    assert!(
        !status_b.contains("Desktop seq 3 must not leak"),
        "tampered peer 2 must abort batch with zero partial writes from peer 1"
    );
}
