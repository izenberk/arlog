use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tempfile::TempDir;

use crate::core::domain::{
    MAX_GIT_STDERR_BYTES, MAX_SYNC_BUNDLE_BYTES, MAX_SYNC_LIST_STDOUT_BYTES, MAX_SYNC_REMOTE_REFS,
    RemoteSyncRef, SYNC_BUNDLE_BLOB_NAME, SYNC_REF_PREFIX, format_machine_sync_ref,
    is_lowercase_hex, parse_machine_sync_ref, validate_git_remote_name, validate_machine_id,
    validate_sync_timeout_secs, validate_workspace_id,
};
use crate::core::ports::SyncTransport;
use crate::error::ArlogError;

use super::process::{
    GIT_SYNC_ENV_ALLOWLIST, GitCommandOutput, GitRunError, run_git_bounded_with_options,
};

const MAX_SMALL_STDOUT_BYTES: usize = 65_536;
const NEUTRAL_COMMIT_ENV: &[(&str, &str)] = &[
    ("GIT_AUTHOR_NAME", "arlog"),
    ("GIT_AUTHOR_EMAIL", "arlog@local"),
    ("GIT_AUTHOR_DATE", "1970-01-01T00:00:00Z"),
    ("GIT_COMMITTER_NAME", "arlog"),
    ("GIT_COMMITTER_EMAIL", "arlog@local"),
    ("GIT_COMMITTER_DATE", "1970-01-01T00:00:00Z"),
];
const ORPHAN_COMMIT_MESSAGE: &str = "arlog e2ee sync snapshot";

#[derive(Debug)]
pub struct GitRefSyncTransport {
    workspace_root: PathBuf,
    remote: String,
    git_bin: String,
    timeout_secs: u64,
    deadline: Instant,
    max_bundle_bytes: usize,
    /// Isolated ephemeral bare Git repo used for staging fetches and pushes so untrusted
    /// remote objects, `--depth=1` shallow markers, and `--dry-run` fetches NEVER touch
    /// the user's live `.git/` directory. Auto-deleted on `Drop`.
    staging_repo: Mutex<Option<TempDir>>,
}

impl GitRefSyncTransport {
    pub fn new(
        workspace_root: impl Into<PathBuf>,
        remote: impl Into<String>,
        timeout_secs: u64,
    ) -> Result<Self, ArlogError> {
        let remote = remote.into();
        validate_git_remote_name(&remote)?;
        validate_sync_timeout_secs(timeout_secs)?;
        Ok(Self {
            workspace_root: workspace_root.into(),
            remote,
            git_bin: "git".to_owned(),
            timeout_secs,
            deadline: Instant::now() + Duration::from_secs(timeout_secs),
            max_bundle_bytes: MAX_SYNC_BUNDLE_BYTES,
            staging_repo: Mutex::new(None),
        })
    }

    pub fn with_git_bin(mut self, git_bin: impl Into<String>) -> Self {
        self.git_bin = git_bin.into();
        self
    }

    pub fn with_max_bundle_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bundle_bytes = max_bytes.clamp(1, MAX_SYNC_BUNDLE_BYTES);
        self
    }

    fn remaining_budget(&self) -> Result<Duration, ArlogError> {
        let rem = self.deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(ArlogError::SyncTimeout {
                remote: self.remote.clone(),
                timeout_secs: self.timeout_secs,
            });
        }
        Ok(rem)
    }

    fn run_git_in(
        &self,
        dir: &Path,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
        extra_env: &[(&str, &str)],
        max_stdout_bytes: usize,
    ) -> Result<GitCommandOutput, ArlogError> {
        let budget = self.remaining_budget()?;
        run_git_bounded_with_options(
            &self.git_bin,
            dir,
            args,
            stdin_bytes,
            GIT_SYNC_ENV_ALLOWLIST,
            extra_env,
            budget,
            self.timeout_secs,
            max_stdout_bytes,
            MAX_GIT_STDERR_BYTES,
        )
        .map_err(|err| self.map_git_err(err))
    }

    fn run_git(
        &self,
        args: &[&str],
        stdin_bytes: Option<&[u8]>,
        extra_env: &[(&str, &str)],
        max_stdout_bytes: usize,
    ) -> Result<GitCommandOutput, ArlogError> {
        self.run_git_in(
            &self.workspace_root,
            args,
            stdin_bytes,
            extra_env,
            max_stdout_bytes,
        )
    }

    fn map_git_err(&self, err: GitRunError) -> ArlogError {
        match err {
            GitRunError::BinaryNotFound => ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: "git binary is unavailable on PATH".to_owned(),
            },
            GitRunError::TimedOut { timeout_secs } => ArlogError::SyncTimeout {
                remote: self.remote.clone(),
                timeout_secs,
            },
            GitRunError::StdoutOverflow { max_bytes } => ArlogError::PayloadLimitExceeded {
                size_bytes: max_bytes.saturating_add(1),
                max_bytes,
            },
            GitRunError::Unavailable(reason) => ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: redact_credentials_in_text(&reason),
            },
        }
    }

    fn ensure_staging_repo(&self) -> Result<PathBuf, ArlogError> {
        let mut guard = self.staging_repo.lock();
        if let Some(dir) = guard.as_ref() {
            return Ok(dir.path().to_path_buf());
        }
        let dir = TempDir::new().map_err(|source| ArlogError::Io {
            context: "create ephemeral git sync staging repository",
            source,
        })?;
        let init_out = self.run_git_in(
            dir.path(),
            &["-c", "init.defaultBranch=main", "init", "--bare", "--quiet"],
            None,
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if init_out.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!(
                    "failed initializing ephemeral git staging repo: {}",
                    stderr_snippet(&init_out.stderr)
                ),
            });
        }
        let path = dir.path().to_path_buf();
        *guard = Some(dir);
        Ok(path)
    }

    fn ensure_git_repo_and_remote_url(&self, for_push: bool) -> Result<String, ArlogError> {
        let rev = self.run_git(
            &["rev-parse", "--git-dir"],
            None,
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if rev.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!(
                    "workspace is not a valid git repository: {}",
                    stderr_snippet(&rev.stderr)
                ),
            });
        }
        let args: &[&str] = if for_push {
            &["remote", "get-url", "--push", "--", &self.remote]
        } else {
            &["remote", "get-url", "--", &self.remote]
        };
        let url_out = self.run_git(args, None, &[], MAX_SMALL_STDOUT_BYTES)?;
        if url_out.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!(
                    "git remote `{}` is not configured: {}",
                    self.remote,
                    stderr_snippet(&url_out.stderr)
                ),
            });
        }
        let raw_url = String::from_utf8_lossy(&url_out.stdout).trim().to_owned();
        if raw_url.is_empty() {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!("git remote `{}` has an empty URL", self.remote),
            });
        }
        Ok(raw_url)
    }

    fn resolve_remote_target_for_staging(&self, raw_url: &str) -> Result<String, ArlogError> {
        if raw_url.starts_with('-') {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: "configured remote URL must not start with '-'".to_owned(),
            });
        }
        if raw_url.to_ascii_lowercase().starts_with("ext::") {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: "remote uses forbidden `ext::` git transport protocol".to_owned(),
            });
        }
        // Absolutize relative local filesystem remotes so the isolated staging repo resolves them.
        if !raw_url.contains("://") && !raw_url.contains(':') {
            let p = Path::new(raw_url);
            if p.is_relative() {
                return Ok(self.workspace_root.join(p).to_string_lossy().into_owned());
            }
        }
        Ok(raw_url.to_owned())
    }

    fn tracking_ref_name(&self, workspace_id: &str, machine_id: &str) -> String {
        format!(
            "{SYNC_REF_PREFIX}/remotes/{}/{workspace_id}/machines/{machine_id}",
            self.remote
        )
    }

    fn staging_ref_name(kind: &str, workspace_id: &str, machine_id: &str) -> String {
        format!("{SYNC_REF_PREFIX}/{kind}/{workspace_id}/machines/{machine_id}")
    }

    fn parse_valid_oid(&self, raw: &[u8], context: &str) -> Result<String, ArlogError> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!("{context}: git returned non-UTF-8 OID"),
            })?
            .trim();
        if !is_valid_git_oid(text) {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!(
                    "{context}: unexpected git OID `{}`",
                    sanitize_display_token(text, 80)
                ),
            });
        }
        Ok(text.to_owned())
    }
}

impl SyncTransport for GitRefSyncTransport {
    fn remote_name(&self) -> &str {
        &self.remote
    }

    fn remote_url_redacted(&self) -> Result<String, ArlogError> {
        let raw = self.ensure_git_repo_and_remote_url(false)?;
        Ok(redact_remote_url(&raw))
    }

    fn list_remote_refs(
        &self,
        workspace_id: Option<&str>,
    ) -> Result<Vec<RemoteSyncRef>, ArlogError> {
        if let Some(ws) = workspace_id {
            validate_workspace_id(ws)?;
        }
        let raw_url = self.ensure_git_repo_and_remote_url(false)?;
        let _ = self.resolve_remote_target_for_staging(&raw_url)?;

        let pattern = match workspace_id {
            Some(ws) => format!("{SYNC_REF_PREFIX}/{ws}/machines/*"),
            None => format!("{SYNC_REF_PREFIX}/*/machines/*"),
        };
        let out = self.run_git(
            &[
                "-c",
                "protocol.ext.allow=never",
                "-c",
                "gc.auto=0",
                "-c",
                "maintenance.auto=false",
                "ls-remote",
                "--refs",
                "--",
                &self.remote,
                &pattern,
            ],
            None,
            &[],
            MAX_SYNC_LIST_STDOUT_BYTES,
        )?;
        if out.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!("git ls-remote failed: {}", stderr_snippet(&out.stderr)),
            });
        }

        let text =
            std::str::from_utf8(&out.stdout).map_err(|_| ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: "git ls-remote returned non-UTF-8 output".to_owned(),
            })?;

        let mut dedup: BTreeMap<(String, String), RemoteSyncRef> = BTreeMap::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((oid, ref_name)) = trimmed.split_once('\t') else {
                continue;
            };
            if !is_valid_git_oid(oid) {
                return Err(ArlogError::SyncTransportFailed {
                    remote: self.remote.clone(),
                    reason: format!(
                        "invalid OID in git ls-remote output for `{}`",
                        sanitize_display_token(ref_name, 128)
                    ),
                });
            }
            let Some((ws, mid)) = parse_machine_sync_ref(ref_name) else {
                continue;
            };
            if let Some(expected_ws) = workspace_id
                && ws != expected_ws
            {
                continue;
            }
            if dedup.len() >= MAX_SYNC_REMOTE_REFS {
                return Err(ArlogError::SyncTransportFailed {
                    remote: self.remote.clone(),
                    reason: format!(
                        "remote ref count exceeds maximum of {MAX_SYNC_REMOTE_REFS} refs under {SYNC_REF_PREFIX}/"
                    ),
                });
            }
            dedup.insert(
                (ws.to_owned(), mid.to_owned()),
                RemoteSyncRef {
                    workspace_id: ws.to_owned(),
                    machine_id: mid.to_owned(),
                    ref_name: ref_name.to_owned(),
                    commit_oid: oid.to_owned(),
                },
            );
        }

        Ok(dedup.into_values().collect())
    }

    fn list_local_tracking_refs(
        &self,
        workspace_id: &str,
    ) -> Result<BTreeMap<String, String>, ArlogError> {
        validate_workspace_id(workspace_id)?;
        let _ = self.ensure_git_repo_and_remote_url(false)?;

        let prefix = format!(
            "{SYNC_REF_PREFIX}/remotes/{}/{workspace_id}/machines/",
            self.remote
        );
        let out = self.run_git(
            &[
                "for-each-ref",
                "--format=%(objectname)\t%(refname)",
                &prefix,
            ],
            None,
            &[],
            MAX_SYNC_LIST_STDOUT_BYTES,
        )?;
        if out.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!("git for-each-ref failed: {}", stderr_snippet(&out.stderr)),
            });
        }
        let text =
            std::str::from_utf8(&out.stdout).map_err(|_| ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: "git for-each-ref returned non-UTF-8 output".to_owned(),
            })?;

        let mut map = BTreeMap::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((oid, ref_name)) = trimmed.split_once('\t') else {
                continue;
            };
            if !is_valid_git_oid(oid) {
                continue;
            }
            let Some(mid) = ref_name.strip_prefix(&prefix) else {
                continue;
            };
            if validate_machine_id(mid).is_err() {
                continue;
            }
            if map.len() >= MAX_SYNC_REMOTE_REFS {
                break;
            }
            map.insert(mid.to_owned(), oid.to_owned());
        }
        Ok(map)
    }

    fn push_bundle(
        &self,
        workspace_id: &str,
        machine_id: &str,
        wire: &[u8],
    ) -> Result<RemoteSyncRef, ArlogError> {
        let remote_ref = format_machine_sync_ref(workspace_id, machine_id)?;
        if wire.len() > self.max_bundle_bytes {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: wire.len(),
                max_bytes: self.max_bundle_bytes,
            });
        }
        let raw_push_url = self.ensure_git_repo_and_remote_url(true)?;
        let push_url = self.resolve_remote_target_for_staging(&raw_push_url)?;
        let staging_dir = self.ensure_staging_repo()?;

        // 1. Write encrypted bundle as a blob inside the isolated ephemeral bare repo.
        let blob_out = self.run_git_in(
            &staging_dir,
            &["hash-object", "-w", "--stdin"],
            Some(wire),
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if blob_out.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!(
                    "git hash-object failed: {}",
                    stderr_snippet(&blob_out.stderr)
                ),
            });
        }
        let blob_oid = self.parse_valid_oid(&blob_out.stdout, "git hash-object")?;

        // 2. Build single-entry tree containing strictly `100644 blob <oid>\tbundle.arlog`.
        let tree_input = format!("100644 blob {blob_oid}\t{SYNC_BUNDLE_BLOB_NAME}\n");
        let tree_out = self.run_git_in(
            &staging_dir,
            &["mktree"],
            Some(tree_input.as_bytes()),
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if tree_out.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!("git mktree failed: {}", stderr_snippet(&tree_out.stderr)),
            });
        }
        let tree_oid = self.parse_valid_oid(&tree_out.stdout, "git mktree")?;

        // 3. Create neutral orphan commit (zero parent history bloat, zero personal metadata leak).
        let commit_out = self.run_git_in(
            &staging_dir,
            &["commit-tree", &tree_oid, "-m", ORPHAN_COMMIT_MESSAGE],
            None,
            NEUTRAL_COMMIT_ENV,
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if commit_out.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!(
                    "git commit-tree failed: {}",
                    stderr_snippet(&commit_out.stderr)
                ),
            });
        }
        let commit_oid = self.parse_valid_oid(&commit_out.stdout, "git commit-tree")?;

        // 4. Pin inside staging repo and push to remote (disabling hooks, ext::, gpgSign, gc).
        let stage_ref = Self::staging_ref_name("push", workspace_id, machine_id);
        let pin_out = self.run_git_in(
            &staging_dir,
            &["update-ref", &stage_ref, &commit_oid],
            None,
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if pin_out.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!("git update-ref failed: {}", stderr_snippet(&pin_out.stderr)),
            });
        }

        let refspec = format!("+{stage_ref}:{remote_ref}");
        let push_out = self.run_git_in(
            &staging_dir,
            &[
                "-c",
                "protocol.ext.allow=never",
                "-c",
                "push.gpgSign=false",
                "-c",
                "gc.auto=0",
                "-c",
                "maintenance.auto=false",
                "push",
                "--no-verify",
                "--",
                &push_url,
                &refspec,
            ],
            None,
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if push_out.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!("git push failed: {}", stderr_snippet(&push_out.stderr)),
            });
        }

        // 5. Mirror verified orphan commit into local tracking ref from staging repo (local-only).
        let tracking_ref = self.tracking_ref_name(workspace_id, machine_id);
        let stage_path_str = staging_dir.to_string_lossy().into_owned();
        let local_refspec = format!("+{stage_ref}:{tracking_ref}");
        let mirror_out = self.run_git(
            &[
                "-c",
                "protocol.ext.allow=never",
                "-c",
                "gc.auto=0",
                "-c",
                "maintenance.auto=false",
                "fetch",
                "--no-tags",
                "--no-recurse-submodules",
                "--",
                &stage_path_str,
                &local_refspec,
            ],
            None,
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if mirror_out.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!(
                    "pushed to remote, but failed updating local tracking ref `{tracking_ref}`: {}",
                    stderr_snippet(&mirror_out.stderr)
                ),
            });
        }

        Ok(RemoteSyncRef {
            workspace_id: workspace_id.to_owned(),
            machine_id: machine_id.to_owned(),
            ref_name: remote_ref,
            commit_oid,
        })
    }

    fn fetch_bundle(&self, remote_ref: &RemoteSyncRef) -> Result<Vec<u8>, ArlogError> {
        let expected_ref =
            format_machine_sync_ref(&remote_ref.workspace_id, &remote_ref.machine_id)?;
        if remote_ref.ref_name != expected_ref {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "remote ref `{}` does not match canonical ref `{expected_ref}`",
                    sanitize_display_token(&remote_ref.ref_name, 128)
                ),
            });
        }
        if !is_valid_git_oid(&remote_ref.commit_oid) {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!(
                    "invalid commit OID `{}`",
                    sanitize_display_token(&remote_ref.commit_oid, 80)
                ),
            });
        }
        let raw_fetch_url = self.ensure_git_repo_and_remote_url(false)?;
        let fetch_url = self.resolve_remote_target_for_staging(&raw_fetch_url)?;
        let staging_dir = self.ensure_staging_repo()?;

        // Fetch into the isolated ephemeral bare staging repo so untrusted remote packfiles
        // and `--depth=1` shallow markers NEVER touch the user's live `.git/` directory.
        let stage_ref =
            Self::staging_ref_name("fetch", &remote_ref.workspace_id, &remote_ref.machine_id);
        let refspec = format!("+{}:{stage_ref}", remote_ref.ref_name);
        let fetch_out = self.run_git_in(
            &staging_dir,
            &[
                "-c",
                "protocol.ext.allow=never",
                "-c",
                "fetch.fsckObjects=true",
                "-c",
                "gc.auto=0",
                "-c",
                "maintenance.auto=false",
                "fetch",
                "--no-tags",
                "--no-recurse-submodules",
                "--depth=1",
                "--",
                &fetch_url,
                &refspec,
            ],
            None,
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if fetch_out.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!("git fetch failed: {}", stderr_snippet(&fetch_out.stderr)),
            });
        }

        let target_commit_spec = format!("{stage_ref}^{{commit}}");
        let rev_out = self.run_git_in(
            &staging_dir,
            &["rev-parse", "--verify", "-q", &target_commit_spec],
            None,
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if rev_out.exit_code != 0 {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "fetched ref `{}` does not resolve to a valid commit",
                    remote_ref.ref_name
                ),
            });
        }
        let fetched_oid = self.parse_valid_oid(&rev_out.stdout, "git rev-parse fetched commit")?;
        if fetched_oid != remote_ref.commit_oid {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!(
                    "remote ref `{}` moved concurrently during fetch (expected {}, fetched {}); retry pull",
                    remote_ref.ref_name, remote_ref.commit_oid, fetched_oid
                ),
            });
        }

        // Inspect raw commit header to strictly enforce a 0-parent orphan commit (note: Git
        // `--depth=1` keeps `parent <oid>` headers intact in the commit object, so checking the
        // raw commit header reliably detects non-orphan commits without needing parent objects).
        let commit_obj_out = self.run_git_in(
            &staging_dir,
            &["cat-file", "commit", &fetched_oid],
            None,
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if commit_obj_out.exit_code != 0 || commit_has_parent_header(&commit_obj_out.stdout) {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "remote ref `{}` does not point to an orphan commit (non-orphan history rejected)",
                    remote_ref.ref_name
                ),
            });
        }
        // Remove the ephemeral `--depth=1` shallow boundary file inside `staging_dir` now that
        // we proved the commit has zero parents, so local mirroring never inherits shallow state.
        let _ = std::fs::remove_file(staging_dir.join("shallow"));

        // Validate the remote commit tree contains strictly one `100644 blob <oid>\tbundle.arlog`.
        let tree_out = self.run_git_in(
            &staging_dir,
            &["ls-tree", "--full-tree", "-z", &fetched_oid],
            None,
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if tree_out.exit_code != 0 {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "failed inspecting fetched sync commit tree: {}",
                    stderr_snippet(&tree_out.stderr)
                ),
            });
        }
        let blob_oid = parse_strict_single_bundle_tree(&tree_out.stdout)?;

        // Pre-read blob size check BEFORE allocating or streaming bytes from Git.
        let size_out = self.run_git_in(
            &staging_dir,
            &["cat-file", "-s", &blob_oid],
            None,
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if size_out.exit_code != 0 {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "failed reading remote bundle blob size: {}",
                    stderr_snippet(&size_out.stderr)
                ),
            });
        }
        let size_str = std::str::from_utf8(&size_out.stdout)
            .map_err(|_| ArlogError::SyncBundleInvalid {
                reason: "git cat-file -s returned non-UTF-8 size".to_owned(),
            })?
            .trim();
        let blob_size: u64 = size_str
            .parse()
            .map_err(|_| ArlogError::SyncBundleInvalid {
                reason: format!("invalid blob size `{size_str}` from git cat-file -s"),
            })?;
        if blob_size > self.max_bundle_bytes as u64 {
            return Err(ArlogError::PayloadLimitExceeded {
                size_bytes: usize::try_from(blob_size).unwrap_or(usize::MAX),
                max_bytes: self.max_bundle_bytes,
            });
        }

        let blob_out = self.run_git_in(
            &staging_dir,
            &["cat-file", "blob", &blob_oid],
            None,
            &[],
            self.max_bundle_bytes,
        )?;
        if blob_out.exit_code != 0 {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "failed reading remote bundle blob: {}",
                    stderr_snippet(&blob_out.stderr)
                ),
            });
        }
        if blob_out.stdout.len() as u64 != blob_size
            || blob_out.stdout.len() > self.max_bundle_bytes
        {
            return Err(ArlogError::SyncBundleInvalid {
                reason: format!(
                    "remote bundle blob size mismatch (header reported {blob_size} bytes, read {} bytes)",
                    blob_out.stdout.len()
                ),
            });
        }

        Ok(blob_out.stdout)
    }

    fn record_fetched_tracking_ref(&self, remote_ref: &RemoteSyncRef) -> Result<(), ArlogError> {
        let _ = format_machine_sync_ref(&remote_ref.workspace_id, &remote_ref.machine_id)?;
        if !is_valid_git_oid(&remote_ref.commit_oid) {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!(
                    "invalid commit OID `{}`",
                    sanitize_display_token(&remote_ref.commit_oid, 80)
                ),
            });
        }
        let stage_path = {
            let guard = self.staging_repo.lock();
            guard.as_ref().map(|d| d.path().to_path_buf())
        };
        let Some(staging_dir) = stage_path else {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: "staging repository is unavailable for tracking ref update".to_owned(),
            });
        };

        // Import the already-verified 0-parent orphan commit from local staging_repo into the
        // live tracking ref without `--depth=1` (zero network I/O, zero `.git/shallow` risk).
        let stage_ref =
            Self::staging_ref_name("fetch", &remote_ref.workspace_id, &remote_ref.machine_id);
        let tracking_ref = self.tracking_ref_name(&remote_ref.workspace_id, &remote_ref.machine_id);
        let stage_path_str = staging_dir.to_string_lossy().into_owned();
        let refspec = format!("+{stage_ref}:{tracking_ref}");
        let out = self.run_git(
            &[
                "-c",
                "protocol.ext.allow=never",
                "-c",
                "gc.auto=0",
                "-c",
                "maintenance.auto=false",
                "fetch",
                "--no-tags",
                "--no-recurse-submodules",
                "--",
                &stage_path_str,
                &refspec,
            ],
            None,
            &[],
            MAX_SMALL_STDOUT_BYTES,
        )?;
        if out.exit_code != 0 {
            return Err(ArlogError::SyncTransportFailed {
                remote: self.remote.clone(),
                reason: format!(
                    "failed updating local sync tracking ref `{tracking_ref}`: {}",
                    stderr_snippet(&out.stderr)
                ),
            });
        }
        Ok(())
    }
}

fn parse_strict_single_bundle_tree(raw: &[u8]) -> Result<String, ArlogError> {
    let trimmed = raw.strip_suffix(b"\0").unwrap_or(raw);
    if trimmed.is_empty() {
        return Err(ArlogError::SyncBundleInvalid {
            reason: "remote sync commit tree is empty (expected single `bundle.arlog` blob)"
                .to_owned(),
        });
    }
    let mut entries = trimmed.split(|&b| b == 0);
    let first = entries
        .next()
        .ok_or_else(|| ArlogError::SyncBundleInvalid {
            reason: "remote sync commit tree is missing `bundle.arlog`".to_owned(),
        })?;
    if entries.next().is_some() {
        return Err(ArlogError::SyncBundleInvalid {
            reason: "remote sync commit tree contains unexpected extra entries".to_owned(),
        });
    }
    let entry_str = std::str::from_utf8(first).map_err(|_| ArlogError::SyncBundleInvalid {
        reason: "remote sync commit tree entry is not valid UTF-8".to_owned(),
    })?;
    let Some((meta, name)) = entry_str.split_once('\t') else {
        return Err(ArlogError::SyncBundleInvalid {
            reason: "malformed git ls-tree entry in remote sync commit".to_owned(),
        });
    };
    if name != SYNC_BUNDLE_BLOB_NAME {
        return Err(ArlogError::SyncBundleInvalid {
            reason: format!(
                "remote sync commit tree entry `{}` does not match `{SYNC_BUNDLE_BLOB_NAME}`",
                sanitize_display_token(name, 128)
            ),
        });
    }
    let mut parts = meta.split_whitespace();
    let mode = parts.next().unwrap_or("");
    let kind = parts.next().unwrap_or("");
    let oid = parts.next().unwrap_or("");
    if parts.next().is_some() || mode != "100644" || kind != "blob" || !is_valid_git_oid(oid) {
        return Err(ArlogError::SyncBundleInvalid {
            reason: format!(
                "remote sync commit tree entry must be `100644 blob <oid>`, found `{}`",
                sanitize_display_token(meta, 128)
            ),
        });
    }
    Ok(oid.to_owned())
}

fn commit_has_parent_header(raw_commit: &[u8]) -> bool {
    let text = String::from_utf8_lossy(raw_commit);
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if line.starts_with("parent ") {
            return true;
        }
    }
    false
}

fn is_valid_git_oid(oid: &str) -> bool {
    (oid.len() == 40 || oid.len() == 64) && is_lowercase_hex(oid)
}

fn sanitize_display_token(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        // Strip ANSI CSI sequences (\x1b[...letter).
        if ch == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                let _ = chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch.is_control() {
            continue;
        }
        out.push(ch);
        if out.chars().count() >= max_chars {
            break;
        }
    }
    out
}

fn stderr_snippet(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let redacted = redact_credentials_in_text(&text);
    let single: String = sanitize_display_token(&redacted.replace(['\n', '\r', '\t'], " "), 256)
        .trim()
        .to_owned();
    if single.is_empty() {
        "unknown git error".to_owned()
    } else {
        single
    }
}

/// Redacts embedded URL/SCP credentials across arbitrary diagnostic text (such as Git stderr).
pub fn redact_credentials_in_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut cur = raw;
    while !cur.is_empty() {
        if let Some(ws_idx) = cur.find(char::is_whitespace) {
            let (token, rest) = cur.split_at(ws_idx);
            out.push_str(&redact_wrapped_token(token));
            let next_non_ws = rest
                .find(|c: char| !c.is_whitespace())
                .unwrap_or(rest.len());
            out.push_str(&rest[..next_non_ws]);
            cur = &rest[next_non_ws..];
        } else {
            out.push_str(&redact_wrapped_token(cur));
            break;
        }
    }
    out
}

fn redact_wrapped_token(token: &str) -> String {
    let lead_trim = token.trim_start_matches(['\'', '"', '`', '(', '[']);
    let lead_len = token.len().saturating_sub(lead_trim.len());
    let core = lead_trim.trim_end_matches(['\'', '"', '`', ')', ']', ':', ',', ';', '.']);
    let trail_start = lead_len.saturating_add(core.len());
    if core.contains("://") || core.contains('@') {
        let mut out = String::with_capacity(token.len());
        out.push_str(&token[..lead_len]);
        out.push_str(&redact_remote_url(core));
        out.push_str(&token[trail_start..]);
        out
    } else {
        token.to_owned()
    }
}

/// Redacts embedded userinfo credentials from remote URLs before displaying them in CLI/JSON
/// output (e.g. `https://user:token@github.com/org/repo.git` -> `https://***@github.com/org/repo.git`).
pub fn redact_remote_url(raw: &str) -> String {
    let cleaned: String = raw.trim().chars().filter(|c| !c.is_control()).collect();
    if let Some(scheme_pos) = cleaned.find("://") {
        let authority_start = scheme_pos + 3;
        let rest = &cleaned[authority_start..];
        let authority_end = rest
            .find(['/', '?', '#'])
            .map(|idx| authority_start + idx)
            .unwrap_or(cleaned.len());
        let authority = &cleaned[authority_start..authority_end];
        if let Some(at_rel) = authority.rfind('@') {
            let mut out = String::with_capacity(cleaned.len());
            out.push_str(&cleaned[..authority_start]);
            out.push_str("***@");
            out.push_str(&authority[at_rel + 1..]);
            out.push_str(&cleaned[authority_end..]);
            return out;
        }
    } else if let Some(colon_host_end) = cleaned.find(':') {
        // SCP-style `user:pass@host:path` (only redact when `:` appears inside userinfo before `@`).
        let prefix = &cleaned[..cleaned.find('/').unwrap_or(cleaned.len())];
        if let Some(at_pos) = prefix.rfind('@')
            && colon_host_end < at_pos
        {
            let mut out = String::with_capacity(cleaned.len());
            out.push_str("***@");
            out.push_str(&cleaned[at_pos + 1..]);
            return out;
        }
    }
    cleaned
}
