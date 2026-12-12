#![forbid(unsafe_code)]

use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use serde_json::Value;
use tempfile::TempDir;

use arlog::adapters::inbound::relay::{RelayServer, RelayServerConfig};
use arlog::adapters::outbound::SystemClock;
use arlog::adapters::outbound::crypto::{Ed25519RelayAuthVerifier, KEYSTORE_ENV_VAR};
use arlog::adapters::outbound::filestore::FileRelayStore;
use arlog::core::domain::{
    DEFAULT_RELAY_QUOTA_BYTES, MAX_EMBEDDED_CLI_REF_BYTES, POLICY_DIR_ENV_VAR, SYNC_RELAY_ENV_VAR,
};
use arlog::core::services::RelayService;

fn arlog_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_arlog"))
}

fn run_arlog_env(
    cwd: &Path,
    ks: &Path,
    policy_dir: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let mut cmd = arlog_bin();
    cmd.current_dir(cwd)
        .env(KEYSTORE_ENV_VAR, ks)
        .env(POLICY_DIR_ENV_VAR, policy_dir)
        .env_remove("ARLOG_PASSPHRASE")
        .env_remove(SYNC_RELAY_ENV_VAR)
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn arlog binary")
}

fn run_arlog(cwd: &Path, ks: &Path, policy_dir: &Path, args: &[&str]) -> Output {
    run_arlog_env(cwd, ks, policy_dir, &[], args)
}

fn assert_ok(out: &Output, label: &str) -> String {
    assert!(
        out.status.success(),
        "{label} failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn git_cmd(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn init_git_with_bare_origin(ws: &Path, bare_origin: &Path) {
    git_cmd(bare_origin, &["init", "--bare"]);
    git_cmd(ws, &["init"]);
    fs::write(ws.join("README.md"), "hello\n").expect("write readme");
    git_cmd(ws, &["add", "README.md"]);
    git_cmd(ws, &["commit", "-m", "initial"]);
    git_cmd(
        ws,
        &[
            "remote",
            "add",
            "origin",
            bare_origin.to_str().expect("utf8 bare origin path"),
        ],
    );
}

fn bare_origin_arlog_refs(bare_origin: &Path) -> Vec<String> {
    let out = git_cmd(bare_origin, &["for-each-ref", "refs/arlog"]);
    out.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

struct RunningRelay {
    url: String,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl RunningRelay {
    fn start(relay_dir: &Path) -> Self {
        let store =
            FileRelayStore::open(relay_dir, DEFAULT_RELAY_QUOTA_BYTES).expect("open relay store");
        let svc = RelayService::new(store, Ed25519RelayAuthVerifier, SystemClock::new());
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let cfg = RelayServerConfig::new(addr, Duration::from_secs(5));
        let server = RelayServer::bind(svc, cfg).expect("bind relay server");
        let local_addr = server.local_addr();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            server.run(stop_clone).expect("relay server run cleanly");
        });
        Self {
            url: format!("http://{local_addr}"),
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for RunningRelay {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn setup_enrolled_workspace(
    ws: &Path,
    ks: &Path,
    policy_dir: &Path,
    relay_dir: &Path,
    machine_id: &str,
) -> String {
    assert_ok(&run_arlog(ws, ks, policy_dir, &["init"]), "arlog init");
    assert_ok(
        &run_arlog(ws, ks, policy_dir, &["machine", "init", "--id", machine_id]),
        "machine init",
    );
    let root_json: Value = serde_json::from_str(&assert_ok(
        &run_arlog(ws, ks, policy_dir, &["key", "init-root", "--json"]),
        "key init-root",
    ))
    .expect("parse root json");
    let workspace_id = root_json["workspace_id"]
        .as_str()
        .expect("workspace_id")
        .to_owned();
    let root_pubkey = root_json["root_public_key"]
        .as_str()
        .expect("root_public_key")
        .to_owned();
    assert_ok(
        &run_arlog(
            ws,
            ks,
            policy_dir,
            &[
                "serve",
                "bootstrap",
                "--data-dir",
                relay_dir.to_str().expect("relay dir"),
                "--workspace-id",
                &workspace_id,
                "--root-pubkey",
                &root_pubkey,
            ],
        ),
        "serve bootstrap",
    );
    workspace_id
}

fn dir_contains_substring(dir: &Path, needle: &str) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if dir_contains_substring(&p, needle) {
                return true;
            }
        } else if let Ok(bytes) = fs::read(&p)
            && String::from_utf8_lossy(&bytes).contains(needle)
        {
            return true;
        }
    }
    false
}

#[test]
fn oracle_2_global_and_workspace_two_layer_inheritance_and_isolation() {
    let tmp = TempDir::new().expect("tempdir");
    let non_ws = tmp.path().join("outside");
    let ws_a = tmp.path().join("ws_a");
    let ws_b = tmp.path().join("ws_b");
    let bare_a = tmp.path().join("bare_a.git");
    let bare_b = tmp.path().join("bare_b.git");
    let ks_a = tmp.path().join("ks_a");
    let ks_peer = tmp.path().join("ks_peer");
    let ws_peer = tmp.path().join("ws_peer");
    let policy_dir = tmp.path().join("policies");
    let relay_dir = tmp.path().join("relay_data");
    for d in [
        &non_ws, &ws_a, &ws_b, &bare_a, &bare_b, &ws_peer, &relay_dir,
    ] {
        fs::create_dir_all(d).expect("mkdir");
    }

    init_git_with_bare_origin(&ws_a, &bare_a);
    init_git_with_bare_origin(&ws_b, &bare_b);
    let ws_a_id = setup_enrolled_workspace(&ws_a, &ks_a, &policy_dir, &relay_dir, "laptop-a");
    let _ws_b_id = setup_enrolled_workspace(&ws_b, &ks_a, &policy_dir, &relay_dir, "laptop-a");

    let relay = RunningRelay::start(&relay_dir);

    // 1. Set global default OUTSIDE any initialized workspace!
    let set_out = assert_ok(
        &run_arlog(
            &non_ws,
            &ks_a,
            &policy_dir,
            &[
                "sync", "remote", "set", "--global", "--relay", &relay.url, "--json",
            ],
        ),
        "sync remote set --global outside workspace",
    );
    let set_json: Value = serde_json::from_str(&set_out).expect("parse set json");
    assert_eq!(set_json["scope"], "global");
    assert_eq!(set_json["target"]["kind"], "relay");
    assert_eq!(set_json["target"]["url"], relay.url);

    // `sync remote show` works outside any workspace.
    let show_outside: Value = serde_json::from_str(&assert_ok(
        &run_arlog(
            &non_ws,
            &ks_a,
            &policy_dir,
            &["sync", "remote", "show", "--json"],
        ),
        "sync remote show outside workspace",
    ))
    .expect("parse show json");
    assert_eq!(show_outside["active_source"], "global_default");
    assert_eq!(show_outside["active_target"]["url"], relay.url);
    assert!(show_outside["workspace_root"].is_null());

    // 2. Bare `machine enroll` (no --relay!) inherits global relay.
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &policy_dir,
            &["machine", "enroll", "--id", "laptop-a"],
        ),
        "bare machine enroll inherits global relay",
    );

    // 3. Bare `sync push` and `sync status` in ws_a inherit global relay (Git origin untouched!).
    let push_json: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws_a, &ks_a, &policy_dir, &["sync", "push", "--json"]),
        "bare sync push in ws_a",
    ))
    .expect("parse push json");
    assert_eq!(push_json["remote"], relay.url);
    assert!(
        bare_origin_arlog_refs(&bare_a).is_empty(),
        "Git origin must remain untouched when global relay is set"
    );

    let status_json: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws_a, &ks_a, &policy_dir, &["sync", "status", "--json"]),
        "bare sync status in ws_a",
    ))
    .expect("parse status json");
    assert_eq!(status_json["remote"], relay.url);

    // 4. Peer pulls from the relay using its own global default without passing --relay.
    let recovery = assert_ok(
        &run_arlog(&ws_a, &ks_a, &policy_dir, &["key", "export-recovery"]),
        "export recovery",
    )
    .trim()
    .to_owned();
    assert_ok(
        &run_arlog(&ws_peer, &ks_peer, &policy_dir, &["init"]),
        "peer init",
    );
    assert_ok(
        &run_arlog(
            &ws_peer,
            &ks_peer,
            &policy_dir,
            &["key", "import-recovery", "--token", &recovery],
        ),
        "peer import recovery",
    );
    assert_ok(
        &run_arlog(
            &ws_peer,
            &ks_peer,
            &policy_dir,
            &["machine", "init", "--id", "peer-b"],
        ),
        "peer machine init",
    );
    let peer_list: Value = serde_json::from_str(&assert_ok(
        &run_arlog(
            &ws_peer,
            &ks_peer,
            &policy_dir,
            &["machine", "list", "--json"],
        ),
        "peer machine list",
    ))
    .expect("parse peer machines");
    let peer_pubkey = peer_list["machines"]["peer-b"]["public_key"]
        .as_str()
        .expect("peer pubkey");
    // Enroll peer-b on ws_a's workspace via inherited global relay!
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &policy_dir,
            &[
                "machine",
                "enroll",
                "--id",
                "peer-b",
                "--pubkey",
                peer_pubkey,
            ],
        ),
        "enroll peer-b via inherited global relay",
    );
    // Reset ws_peer so it bootstraps cleanly from ws_a_id via bare `sync pull`!
    fs::remove_file(ws_peer.join(".arlog").join("machines.json")).expect("remove local machines");
    assert_ok(
        &run_arlog(
            &non_ws,
            &ks_peer,
            &policy_dir,
            &["sync", "remote", "set", "--global", "--relay", &relay.url],
        ),
        "peer set global relay",
    );
    let pull_json: Value = serde_json::from_str(&assert_ok(
        &run_arlog(
            &ws_peer,
            &ks_peer,
            &policy_dir,
            &["sync", "pull", "--workspace-id", &ws_a_id, "--json"],
        ),
        "bare peer sync pull via global relay",
    ))
    .expect("parse pull json");
    assert_eq!(pull_json["remote"], relay.url);
    assert_eq!(pull_json["applied"], true);

    // 5. Override ws_b to Git `origin`: ws_b pushes to Git `origin`, ws_a still pushes to relay!
    assert_ok(
        &run_arlog(
            &ws_b,
            &ks_a,
            &policy_dir,
            &["sync", "remote", "set", "--remote", "origin"],
        ),
        "set ws_b workspace override to git origin",
    );
    let push_b: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws_b, &ks_a, &policy_dir, &["sync", "push", "--json"]),
        "bare sync push in ws_b hits git origin",
    ))
    .expect("parse ws_b push json");
    assert_eq!(push_b["remote"], "origin");
    assert_eq!(bare_origin_arlog_refs(&bare_b).len(), 1);

    let show_a: Value = serde_json::from_str(&assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &policy_dir,
            &["sync", "remote", "show", "--json"],
        ),
        "show ws_a still inherits global relay",
    ))
    .expect("parse show ws_a");
    assert_eq!(show_a["active_source"], "global_default");
    assert_eq!(show_a["active_target"]["url"], relay.url);

    // 6. Verify `sync watch` fails closed on ws_b (Git override) rather than skipping to global!
    let watch_b = run_arlog(&ws_b, &ks_a, &policy_dir, &["sync", "watch"]);
    assert_eq!(watch_b.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&watch_b.stderr).contains("requires a relay URL"),
        "expected relay-only error on ws_b, got: {}",
        String::from_utf8_lossy(&watch_b.stderr)
    );

    // 7. Zero leakage: `.arlog/` in ws_a and ws_peer must never contain the relay URL.
    assert!(
        !dir_contains_substring(&ws_a.join(".arlog"), &relay.url),
        ".arlog/ must never contain private relay URL"
    );
    assert!(
        !dir_contains_substring(&ws_peer.join(".arlog"), &relay.url),
        ".arlog/ must never contain private relay URL"
    );
}

#[test]
fn oracle_3_inline_set_default_save_after_success_and_dry_run_reject() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let ks = tmp.path().join("ks");
    let policy_dir = tmp.path().join("policies");
    let relay_dir = tmp.path().join("relay_data");
    fs::create_dir_all(&ws).expect("mkdir ws");
    fs::create_dir_all(&relay_dir).expect("mkdir relay");

    let _ws_id = setup_enrolled_workspace(&ws, &ks, &policy_dir, &relay_dir, "laptop-1");
    let relay = RunningRelay::start(&relay_dir);
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &[
                "machine", "enroll", "--relay", &relay.url, "--id", "laptop-1",
            ],
        ),
        "enroll laptop-1",
    );

    // Find a closed local port so push fails immediately.
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("ephemeral port");
        l.local_addr().expect("addr").port()
    };
    let dead_url = format!("http://127.0.0.1:{dead_port}");

    // 1. Failing push with `-u` must NOT save dead_url!
    let bad_push = run_arlog(
        &ws,
        &ks,
        &policy_dir,
        &["sync", "push", "--relay", &dead_url, "-u", "--timeout", "2"],
    );
    assert!(!bad_push.status.success());
    assert!(
        !ks.join("sync_remotes.json").exists(),
        "failed push -u must not create/modify sync_remotes.json"
    );

    // 2. `-u` without `--relay` or `--remote` exits 2 (EXIT_USAGE).
    let no_target_u = run_arlog(&ws, &ks, &policy_dir, &["sync", "push", "-u"]);
    assert_eq!(no_target_u.status.code(), Some(2));

    // 3. `sync pull --dry-run --relay <URL> -u` exits 2 (EXIT_USAGE) without mutating config.
    let dry_run_u = run_arlog(
        &ws,
        &ks,
        &policy_dir,
        &["sync", "pull", "--dry-run", "--relay", &relay.url, "-u"],
    );
    assert_eq!(dry_run_u.status.code(), Some(2));
    assert!(!ks.join("sync_remotes.json").exists());

    // 4. Successful `sync push --relay <live> -u` persists workspace default.
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &["sync", "push", "--relay", &relay.url, "-u"],
        ),
        "sync push --relay <live> -u",
    );
    let show: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws, &ks, &policy_dir, &["sync", "remote", "show", "--json"]),
        "show after push -u",
    ))
    .expect("parse show");
    assert_eq!(show["active_source"], "workspace_default");
    assert_eq!(show["active_target"]["url"], relay.url);

    // 5. Subsequent bare `sync push` targets `<live>` without `--relay`.
    let bare_push: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws, &ks, &policy_dir, &["sync", "push", "--json"]),
        "subsequent bare sync push",
    ))
    .expect("parse bare push");
    assert_eq!(bare_push["remote"], relay.url);
}

#[test]
fn oracle_4_corrupt_config_and_bad_env_fail_closed_without_git_downgrade() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let bare = tmp.path().join("bare.git");
    let ks = tmp.path().join("ks");
    let policy_dir = tmp.path().join("policies");
    let relay_dir = tmp.path().join("relay_data");
    for d in [&ws, &bare, &relay_dir] {
        fs::create_dir_all(d).expect("mkdir");
    }

    init_git_with_bare_origin(&ws, &bare);
    let _ws_id = setup_enrolled_workspace(&ws, &ks, &policy_dir, &relay_dir, "laptop-1");
    let relay = RunningRelay::start(&relay_dir);
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &[
                "machine", "enroll", "--relay", &relay.url, "--id", "laptop-1",
            ],
        ),
        "enroll laptop-1",
    );

    // 1. Valid `ARLOG_RELAY` routes bare push to relay (Git origin untouched).
    let env_push: Value = serde_json::from_str(&assert_ok(
        &run_arlog_env(
            &ws,
            &ks,
            &policy_dir,
            &[(SYNC_RELAY_ENV_VAR, &relay.url)],
            &["sync", "push", "--json"],
        ),
        "bare sync push with valid ARLOG_RELAY",
    ))
    .expect("parse env push");
    assert_eq!(env_push["remote"], relay.url);
    assert!(bare_origin_arlog_refs(&bare).is_empty());

    // 2. Empty/whitespace or https:// ARLOG_RELAY fails closed and NEVER pushes to Git origin!
    for bad_env in [
        "",
        "   ",
        "https://bad.example:8787",
        "http://user:pass@127.0.0.1:8787",
    ] {
        let out = run_arlog_env(
            &ws,
            &ks,
            &policy_dir,
            &[(SYNC_RELAY_ENV_VAR, bad_env)],
            &["sync", "push"],
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "bad ARLOG_RELAY `{bad_env}` must fail closed with exit 1"
        );
        assert!(
            bare_origin_arlog_refs(&bare).is_empty(),
            "bad ARLOG_RELAY `{bad_env}` must NEVER fall back to Git origin"
        );
    }

    // 3. Corrupt `sync_remotes.json` fails closed and NEVER pushes to Git origin.
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &["sync", "remote", "set", "--relay", &relay.url],
        ),
        "seed sync_remotes.json",
    );
    let cfg_path = ks.join("sync_remotes.json");
    fs::write(&cfg_path, b"{not valid json").expect("corrupt config");
    let corrupt_push = run_arlog(&ws, &ks, &policy_dir, &["sync", "push"]);
    assert_eq!(corrupt_push.status.code(), Some(1));
    assert!(bare_origin_arlog_refs(&bare).is_empty());

    // 4. Unknown field in `sync_remotes.json` fails closed (deny_unknown_fields).
    fs::write(&cfg_path, br#"{"schema_version":1,"rogue_field":true}"#)
        .expect("write unknown field");
    let unknown_push = run_arlog(&ws, &ks, &policy_dir, &["sync", "push"]);
    assert_eq!(unknown_push.status.code(), Some(1));
    assert!(bare_origin_arlog_refs(&bare).is_empty());

    // 5. Unix 0644 permissions and symlink both fail closed and NEVER push to Git origin.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};

        fs::write(&cfg_path, br#"{"schema_version":1}"#).expect("restore valid json");
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let perm_push = run_arlog(&ws, &ks, &policy_dir, &["sync", "push"]);
        assert_eq!(perm_push.status.code(), Some(1));
        assert!(bare_origin_arlog_refs(&bare).is_empty());

        let decoy = tmp.path().join("decoy.json");
        fs::write(&decoy, br#"{"schema_version":1}"#).expect("write decoy");
        fs::remove_file(&cfg_path).expect("remove cfg");
        symlink(&decoy, &cfg_path).expect("symlink cfg");
        let sym_push = run_arlog(&ws, &ks, &policy_dir, &["sync", "push"]);
        assert_eq!(sym_push.status.code(), Some(1));
        assert!(bare_origin_arlog_refs(&bare).is_empty());
    }
}

#[test]
fn oracle_5_disable_git_fallback_and_explicit_machine_revoke() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let bare = tmp.path().join("bare.git");
    let ks = tmp.path().join("ks");
    let policy_dir = tmp.path().join("policies");
    let relay_dir = tmp.path().join("relay_data");
    for d in [&ws, &bare, &relay_dir] {
        fs::create_dir_all(d).expect("mkdir");
    }

    init_git_with_bare_origin(&ws, &bare);
    let _ws_id = setup_enrolled_workspace(&ws, &ks, &policy_dir, &relay_dir, "laptop-1");
    let relay = RunningRelay::start(&relay_dir);

    // 1. Enable global `--disable-git-fallback` with no default target.
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &[
                "sync",
                "remote",
                "set",
                "--global",
                "--disable-git-fallback",
            ],
        ),
        "enable global disable-git-fallback",
    );
    let show: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws, &ks, &policy_dir, &["sync", "remote", "show", "--json"]),
        "show when git fallback disabled",
    ))
    .expect("parse show");
    assert_eq!(show["active_source"], "not_configured");
    assert!(show["active_target"].is_null());
    assert_eq!(show["effective_disable_git_fallback"], true);

    // Bare push, pull, status all fail closed (Git origin untouched).
    for sub in ["push", "pull", "status"] {
        let out = run_arlog(&ws, &ks, &policy_dir, &["sync", sub]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "bare `sync {sub}` must fail closed when disable_git_fallback is enabled"
        );
    }
    assert!(bare_origin_arlog_refs(&bare).is_empty());

    // Explicit `--remote origin` still works!
    let explicit_git: Value = serde_json::from_str(&assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &["sync", "push", "--remote", "origin", "--json"],
        ),
        "explicit --remote origin succeeds even with disable_git_fallback",
    ))
    .expect("parse explicit git push");
    assert_eq!(explicit_git["remote"], "origin");
    assert_eq!(bare_origin_arlog_refs(&bare).len(), 1);

    // 2. Configure global relay and enroll laptop-1 + a second machine, then test `machine revoke`.
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &["sync", "remote", "set", "--global", "--relay", &relay.url],
        ),
        "set global relay",
    );
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &["machine", "enroll", "--id", "laptop-1"],
        ),
        "enroll laptop-1 via global relay",
    );
    assert_ok(
        &run_arlog(&ws, &ks, &policy_dir, &["sync", "push"]),
        "push laptop-1 snapshot to relay",
    );

    // Local-only revoke WITHOUT `--relay`: must NOT revoke on the relay!
    // Verify by running `sync status` against the relay (laptop-1 is still authorized on relay).
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &[
                "machine",
                "revoke",
                "--id",
                "laptop-1",
                "--reason",
                "local only test",
            ],
        ),
        "local-only machine revoke",
    );
    let status_after_local_revoke = run_arlog(&ws, &ks, &policy_dir, &["sync", "status", "--json"]);
    assert!(
        status_after_local_revoke.status.success(),
        "local-only revoke must NOT silently revoke laptop-1 on the default relay; stderr: {}",
        String::from_utf8_lossy(&status_after_local_revoke.stderr)
    );

    // Explicit `--relay <URL> --relay-only` revokes on the relay (subsequent relay status returns 403).
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &[
                "machine",
                "revoke",
                "--id",
                "laptop-1",
                "--reason",
                "explicit remote revoke",
                "--relay",
                &relay.url,
                "--relay-only",
            ],
        ),
        "explicit remote machine revoke",
    );
    let status_after_remote_revoke = run_arlog(&ws, &ks, &policy_dir, &["sync", "status"]);
    assert!(
        !status_after_remote_revoke.status.success(),
        "explicit --relay revoke must reject laptop-1 on the relay"
    );
}

#[test]
fn oracle_6_clear_commands_arg_validation_and_skill_caps() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let ks = tmp.path().join("ks");
    let policy_dir = tmp.path().join("policies");
    fs::create_dir_all(&ws).expect("mkdir ws");
    assert_ok(&run_arlog(&ws, &ks, &policy_dir, &["init"]), "init");

    // `sync remote set` with no mutation flags exits 2 (EXIT_USAGE).
    let empty_set = run_arlog(&ws, &ks, &policy_dir, &["sync", "remote", "set"]);
    assert_eq!(empty_set.status.code(), Some(2));

    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &[
                "sync",
                "remote",
                "set",
                "--global",
                "--relay",
                "http://127.0.0.1:8787",
            ],
        ),
        "set global",
    );
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &["sync", "remote", "set", "--remote", "origin"],
        ),
        "set workspace",
    );

    let clear_ws: Value = serde_json::from_str(&assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &["sync", "remote", "clear", "--json"],
        ),
        "clear workspace",
    ))
    .expect("parse clear ws");
    assert_eq!(clear_ws["cleared"], true);

    let clear_global: Value = serde_json::from_str(&assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &["sync", "remote", "clear", "--global", "--json"],
        ),
        "clear global",
    ))
    .expect("parse clear global");
    assert_eq!(clear_global["cleared"], true);

    // Embedded skill size caps remain strictly within budget.
    let skill_bytes =
        fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("skills/arlog-ops/SKILL.md"))
            .expect("read SKILL.md");
    let cli_ref_bytes =
        fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("skills/arlog-ops/references/cli.md"))
            .expect("read references/cli.md");
    assert!(
        skill_bytes.len() <= 5_500,
        "SKILL.md is {} bytes (must be <= 5500)",
        skill_bytes.len()
    );
    assert!(
        cli_ref_bytes.len() <= MAX_EMBEDDED_CLI_REF_BYTES,
        "references/cli.md is {} bytes (must be <= {})",
        cli_ref_bytes.len(),
        MAX_EMBEDDED_CLI_REF_BYTES
    );

    // CLI mutual exclusion checks exit 2 (EXIT_USAGE).
    let both_clear = run_arlog(
        &ws,
        &ks,
        &policy_dir,
        &["sync", "remote", "clear", "--global", "--all-workspaces"],
    );
    assert_eq!(both_clear.status.code(), Some(2));
    let both_push = run_arlog(
        &ws,
        &ks,
        &policy_dir,
        &[
            "sync",
            "push",
            "--relay",
            "http://127.0.0.1:8787",
            "--remote",
            "origin",
        ],
    );
    assert_eq!(both_push.status.code(), Some(2));
    let pull_u_no_target = run_arlog(&ws, &ks, &policy_dir, &["sync", "pull", "-u"]);
    assert_eq!(pull_u_no_target.status.code(), Some(2));

    // `clear --all-workspaces` preserves global default & global_disable_git_fallback.
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &[
                "sync",
                "remote",
                "set",
                "--global",
                "--relay",
                "http://127.0.0.1:8787",
                "--disable-git-fallback",
            ],
        ),
        "set global with disable-git-fallback",
    );
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &["sync", "remote", "set", "--remote", "origin"],
        ),
        "set workspace override",
    );
    let clear_all: Value = serde_json::from_str(&assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &["sync", "remote", "clear", "--all-workspaces", "--json"],
        ),
        "clear all workspaces",
    ))
    .expect("parse clear all");
    assert_eq!(clear_all["removed_workspaces"], 1);
    let show_after: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws, &ks, &policy_dir, &["sync", "remote", "show", "--json"]),
        "show after clear all",
    ))
    .expect("parse show after");
    assert_eq!(show_after["active_source"], "global_default");
    assert_eq!(show_after["global_disable_git_fallback"], true);
    assert_eq!(show_after["total_saved_workspaces"], 0);
}

#[test]
fn redteam_positive_sync_watch_inheritance_and_pull_set_default() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let tmp = TempDir::new().expect("tempdir");
    let ws_a = tmp.path().join("ws_a");
    let ws_peer = tmp.path().join("ws_peer");
    let ks_a = tmp.path().join("ks_a");
    let ks_peer = tmp.path().join("ks_peer");
    let policy_dir = tmp.path().join("policies");
    let relay_dir_1 = tmp.path().join("relay_1");
    let relay_dir_2 = tmp.path().join("relay_2");
    for d in [&ws_a, &ws_peer, &relay_dir_1, &relay_dir_2] {
        fs::create_dir_all(d).expect("mkdir");
    }

    let ws_a_id = setup_enrolled_workspace(&ws_a, &ks_a, &policy_dir, &relay_dir_1, "laptop-a");
    let relay1 = RunningRelay::start(&relay_dir_1);

    // Set global relay on ks_a, enroll, and push snapshot.
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &policy_dir,
            &["sync", "remote", "set", "--global", "--relay", &relay1.url],
        ),
        "set global relay",
    );
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &policy_dir,
            &["machine", "enroll", "--id", "laptop-a"],
        ),
        "enroll laptop-a",
    );
    assert_ok(
        &run_arlog(&ws_a, &ks_a, &policy_dir, &["sync", "push"]),
        "push laptop-a",
    );

    // 1. Positive bare `arlog sync watch --json` (NO `--relay`) connects to inherited global relay!
    let mut child = arlog_bin()
        .current_dir(&ws_a)
        .env(KEYSTORE_ENV_VAR, &ks_a)
        .env(POLICY_DIR_ENV_VAR, &policy_dir)
        .env_remove("ARLOG_PASSPHRASE")
        .env_remove(SYNC_RELAY_ENV_VAR)
        .args(["sync", "watch", "--json", "--fallback-secs", "5"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bare sync watch");

    let stdout = child.stdout.take().expect("watch stdout");
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let reader_handle = thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if tx.send(line.clone()).is_err() {
                break;
            }
            line.clear();
        }
    });

    let first_line = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("expected startup NDJSON line from bare `arlog sync watch`");
    let ev: Value = serde_json::from_str(first_line.trim()).expect("parse watch NDJSON");
    assert_eq!(ev["event"], "started");
    assert_eq!(ev["remote"], relay1.url);

    let _ = child.kill();
    let _ = child.wait();
    let _ = reader_handle.join();

    // 2. Peer tests `sync pull --relay <dead> -u` preserving existing config, then `sync pull --relay <live> -u`.
    let recovery = assert_ok(
        &run_arlog(&ws_a, &ks_a, &policy_dir, &["key", "export-recovery"]),
        "export recovery",
    )
    .trim()
    .to_owned();
    assert_ok(
        &run_arlog(&ws_peer, &ks_peer, &policy_dir, &["init"]),
        "peer init",
    );
    assert_ok(
        &run_arlog(
            &ws_peer,
            &ks_peer,
            &policy_dir,
            &["key", "import-recovery", "--token", &recovery],
        ),
        "peer import recovery",
    );
    assert_ok(
        &run_arlog(
            &ws_peer,
            &ks_peer,
            &policy_dir,
            &["machine", "init", "--id", "peer-b"],
        ),
        "peer init machine",
    );
    let peer_list: Value = serde_json::from_str(&assert_ok(
        &run_arlog(
            &ws_peer,
            &ks_peer,
            &policy_dir,
            &["machine", "list", "--json"],
        ),
        "peer machine list",
    ))
    .expect("parse peer list");
    let peer_pubkey = peer_list["machines"]["peer-b"]["public_key"]
        .as_str()
        .expect("peer pubkey");
    assert_ok(
        &run_arlog(
            &ws_a,
            &ks_a,
            &policy_dir,
            &[
                "machine",
                "enroll",
                "--id",
                "peer-b",
                "--pubkey",
                peer_pubkey,
            ],
        ),
        "enroll peer-b",
    );
    fs::remove_file(ws_peer.join(".arlog").join("machines.json")).expect("reset peer machines");

    // Seed an existing config entry on ks_peer, then run failing `pull -u` against dead port.
    assert_ok(
        &run_arlog(
            &ws_peer,
            &ks_peer,
            &policy_dir,
            &["sync", "remote", "set", "--remote", "origin"],
        ),
        "seed peer workspace config",
    );
    let before_bytes = fs::read(ks_peer.join("sync_remotes.json")).expect("read seeded config");
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("ephemeral port");
        l.local_addr().expect("addr").port()
    };
    let dead_url = format!("http://127.0.0.1:{dead_port}");
    let failed_pull = run_arlog(
        &ws_peer,
        &ks_peer,
        &policy_dir,
        &[
            "sync",
            "pull",
            "--relay",
            &dead_url,
            "-u",
            "--workspace-id",
            &ws_a_id,
            "--timeout",
            "2",
        ],
    );
    assert!(!failed_pull.status.success());
    assert_eq!(
        fs::read(ks_peer.join("sync_remotes.json")).expect("read config after failed pull"),
        before_bytes,
        "failed `sync pull -u` must preserve existing sync_remotes.json byte-for-byte"
    );

    // Succeeding `sync pull --relay <relay1> -u` updates workspace default.
    assert_ok(
        &run_arlog(
            &ws_peer,
            &ks_peer,
            &policy_dir,
            &[
                "sync",
                "pull",
                "--relay",
                &relay1.url,
                "-u",
                "--workspace-id",
                &ws_a_id,
            ],
        ),
        "sync pull --relay <live> -u",
    );
    let bare_pull: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws_peer, &ks_peer, &policy_dir, &["sync", "pull", "--json"]),
        "subsequent bare sync pull hits saved relay",
    ))
    .expect("parse bare pull");
    assert_eq!(bare_pull["remote"], relay1.url);
}

#[test]
fn redteam_high_1_2_3_and_medium_1_2_security_regressions() {
    let tmp = TempDir::new().expect("tempdir");
    let ws = tmp.path().join("ws");
    let bare = tmp.path().join("bare.git");
    let ks = tmp.path().join("ks");
    let policy_dir = tmp.path().join("policies");
    let relay_dir = tmp.path().join("relay_data");
    for d in [&ws, &bare, &relay_dir] {
        fs::create_dir_all(d).expect("mkdir");
    }

    init_git_with_bare_origin(&ws, &bare);
    let _ws_id = setup_enrolled_workspace(&ws, &ks, &policy_dir, &relay_dir, "laptop-1");
    let relay = RunningRelay::start(&relay_dir);
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &[
                "machine", "enroll", "--relay", &relay.url, "--id", "laptop-1",
            ],
        ),
        "enroll laptop-1",
    );

    // HIGH-3: `sync remote set --global` / `clear --global` / `clear --all-workspaces` inside a workspace
    // MUST reject `ARLOG_KEYSTORE_DIR` pointing inside that workspace working tree!
    let inside_ks = ws.join("ks_inside");
    for args in [
        vec!["sync", "remote", "set", "--global", "--relay", &relay.url],
        vec!["sync", "remote", "clear", "--global"],
        vec!["sync", "remote", "clear", "--all-workspaces"],
    ] {
        let out = run_arlog(&ws, &inside_ks, &policy_dir, &args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "`{:?}` must reject keystore inside active workspace",
            args
        );
        assert!(
            !inside_ks.exists(),
            "rejected in-workspace keystore must not be created"
        );
    }

    // MEDIUM-1: `sync push --relay <live> -u --json` with corrupt `sync_remotes.json` fails closed
    // BEFORE network push and produces ZERO stdout (no split JSON success + exit 1).
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &["sync", "remote", "set", "--relay", &relay.url],
        ),
        "seed config",
    );
    fs::write(ks.join("sync_remotes.json"), b"{corrupt").expect("corrupt config");
    let bad_u_push = run_arlog(
        &ws,
        &ks,
        &policy_dir,
        &["sync", "push", "--relay", &relay.url, "-u", "--json"],
    );
    assert_eq!(bad_u_push.status.code(), Some(1));
    assert!(
        bad_u_push.stdout.is_empty(),
        "failed `-u` push must not write a success JSON report to stdout"
    );

    // Precedence: explicit `--relay` (WITHOUT `-u`) still works even when `ARLOG_RELAY` is invalid
    // and `sync_remotes.json` is corrupt.
    let explicit_override = run_arlog_env(
        &ws,
        &ks,
        &policy_dir,
        &[(SYNC_RELAY_ENV_VAR, "https://invalid")],
        &["sync", "push", "--relay", &relay.url, "--json"],
    );
    assert_ok(
        &explicit_override,
        "explicit --relay overrides corrupt config and invalid ARLOG_RELAY",
    );
    assert!(bare_origin_arlog_refs(&bare).is_empty());

    // Restore valid config; test BiDi ARLOG_RELAY and non-UTF-8 ARLOG_RELAY fail closed.
    fs::remove_file(ks.join("sync_remotes.json")).expect("remove corrupt cfg");
    let bidi_env = format!("{}\u{202E}", relay.url);
    let bidi_out = run_arlog_env(
        &ws,
        &ks,
        &policy_dir,
        &[(SYNC_RELAY_ENV_VAR, &bidi_env)],
        &["sync", "push"],
    );
    assert_eq!(bidi_out.status.code(), Some(1));
    assert!(bare_origin_arlog_refs(&bare).is_empty());

    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::{PermissionsExt, symlink};

        // Non-UTF-8 ARLOG_RELAY fails closed without touching Git origin.
        let bad_utf8 = OsStr::from_bytes(b"http://127.0.0.1/\xff");
        let non_utf8_out = arlog_bin()
            .current_dir(&ws)
            .env(KEYSTORE_ENV_VAR, &ks)
            .env(POLICY_DIR_ENV_VAR, &policy_dir)
            .env(SYNC_RELAY_ENV_VAR, bad_utf8)
            .args(["sync", "push"])
            .output()
            .expect("spawn arlog with non-utf8 env");
        assert_eq!(non_utf8_out.status.code(), Some(1));
        assert!(bare_origin_arlog_refs(&bare).is_empty());

        // HIGH-1: Symlinked ARLOG_KEYSTORE_DIR fails closed (and never pushes to Git origin).
        let sym_ks = tmp.path().join("ks_symlink");
        symlink(&ks, &sym_ks).expect("symlink ks");
        let sym_ks_out = run_arlog(&ws, &sym_ks, &policy_dir, &["sync", "push"]);
        assert_eq!(sym_ks_out.status.code(), Some(1));
        assert!(bare_origin_arlog_refs(&bare).is_empty());

        // HIGH-2: 0644 `sync_remotes.lock` fails closed WITHOUT rewriting permissions.
        assert_ok(
            &run_arlog(
                &ws,
                &ks,
                &policy_dir,
                &["sync", "remote", "set", "--relay", &relay.url],
            ),
            "create sync_remotes.lock",
        );
        let lock_path = ks.join("sync_remotes.lock");
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o644)).expect("chmod lock");
        let bad_lock_out = run_arlog(&ws, &ks, &policy_dir, &["sync", "push"]);
        assert_eq!(bad_lock_out.status.code(), Some(1));
        assert!(bare_origin_arlog_refs(&bare).is_empty());
        assert_eq!(
            fs::metadata(&lock_path)
                .expect("stat lock")
                .permissions()
                .mode()
                & 0o777,
            0o644,
            "sync_remotes.lock mode must not be silently repaired"
        );
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).expect("restore lock");
    }

    // `sync push --remote origin -u` persists Git `origin` as workspace default.
    assert_ok(
        &run_arlog(
            &ws,
            &ks,
            &policy_dir,
            &["sync", "push", "--remote", "origin", "-u"],
        ),
        "sync push --remote origin -u",
    );
    let show_git: Value = serde_json::from_str(&assert_ok(
        &run_arlog(&ws, &ks, &policy_dir, &["sync", "remote", "show", "--json"]),
        "show after git push -u",
    ))
    .expect("parse show");
    assert_eq!(show_git["active_source"], "workspace_default");
    assert_eq!(show_git["active_target"]["kind"], "git");
    assert_eq!(show_git["active_target"]["remote"], "origin");
}
