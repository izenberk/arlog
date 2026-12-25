mod digest;
mod porcelain;
mod process;
pub mod sync_transport;

pub use sync_transport::{GitRefSyncTransport, redact_credentials_in_text, redact_remote_url};

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::core::domain::{
    GIT_PROBE_TIMEOUT_SECS, GitStateBinding, MAX_GIT_HASH_FILES, MAX_GIT_STDERR_BYTES,
    MAX_GIT_STDOUT_BYTES, MAX_GIT_SUBMODULES, UntrackedPolicy, is_lowercase_hex,
};
use crate::core::ports::WorkspaceStateProvider;
use crate::error::ArlogError;

use digest::{DigestCaps, DigestInputs, compute_working_tree_digest};
use porcelain::{has_staged_changes, parse_porcelain_v1_z};
use process::{GitRunError, run_git_bounded};

const MAX_GIT_DIR_WALK_DEPTH: usize = 64;

#[derive(Debug, Clone)]
pub struct LiveWorkspaceAudit {
    pub git_state: GitStateBinding,
    pub external_symlinks: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct GitWorkspaceStateProvider {
    workspace_root: PathBuf,
    untracked_policy: UntrackedPolicy,
    git_bin: String,
    probe_timeout_secs: u64,
    extra_watched_paths: Vec<String>,
    caps: DigestCaps,
}

impl GitWorkspaceStateProvider {
    pub fn new(workspace_root: impl Into<PathBuf>, untracked_policy: UntrackedPolicy) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            untracked_policy,
            git_bin: "git".to_owned(),
            probe_timeout_secs: GIT_PROBE_TIMEOUT_SECS,
            extra_watched_paths: Vec::new(),
            caps: DigestCaps::default(),
        }
    }

    pub fn with_extra_watched_paths(mut self, paths: Vec<String>) -> Self {
        self.extra_watched_paths = paths;
        self
    }

    pub fn with_git_bin(mut self, git_bin: impl Into<String>) -> Self {
        self.git_bin = git_bin.into();
        self
    }

    pub fn with_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.probe_timeout_secs = timeout_secs.max(1);
        self
    }

    fn run_git(&self, args: &[&str]) -> Result<process::GitCommandOutput, GitRunError> {
        run_git_bounded(
            &self.git_bin,
            &self.workspace_root,
            args,
            self.probe_timeout_secs,
            MAX_GIT_STDOUT_BYTES,
            MAX_GIT_STDERR_BYTES,
        )
    }

    fn resolve_toplevel(&self) -> Result<Option<PathBuf>, ArlogError> {
        match self.run_git(&["rev-parse", "--is-inside-work-tree", "--show-toplevel"]) {
            Ok(out) if out.exit_code == 0 => {
                let Some(first_nl) = out.stdout.iter().position(|&b| b == b'\n') else {
                    return Err(ArlogError::WorkspaceStateUnavailable {
                        reason: "git rev-parse returned incomplete output".to_owned(),
                    });
                };
                let inside_raw = out.stdout.get(..first_nl).unwrap_or(&[]);
                let inside_raw = inside_raw.strip_suffix(b"\r").unwrap_or(inside_raw);
                if inside_raw != b"true" {
                    return Err(ArlogError::WorkspaceStateUnavailable {
                        reason: "workspace is inside a bare or non-worktree git directory"
                            .to_owned(),
                    });
                }
                let rest = out.stdout.get(first_nl.saturating_add(1)..).unwrap_or(&[]);
                let top_raw = rest.strip_suffix(b"\n").unwrap_or(rest);
                let top_raw = top_raw.strip_suffix(b"\r").unwrap_or(top_raw);
                if top_raw.is_empty() {
                    return Err(ArlogError::WorkspaceStateUnavailable {
                        reason: "git rev-parse did not report repository toplevel".to_owned(),
                    });
                }
                let top = bytes_to_path_buf(top_raw)?;
                Ok(Some(top))
            }
            Ok(out) => {
                let stderr_lower = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
                if stderr_lower.contains("not a git repository") {
                    if has_dot_git_upward(&self.workspace_root) {
                        Err(ArlogError::WorkspaceStateUnavailable {
                            reason: "corrupt or unreadable git repository (.git present but rejected by git)"
                                .to_owned(),
                        })
                    } else {
                        Ok(None)
                    }
                } else {
                    Err(ArlogError::WorkspaceStateUnavailable {
                        reason: format!(
                            "git rev-parse failed (exit {}): {}",
                            out.exit_code,
                            stderr_lower.trim()
                        ),
                    })
                }
            }
            Err(GitRunError::BinaryNotFound) => {
                if has_dot_git_upward(&self.workspace_root) {
                    Err(ArlogError::WorkspaceStateUnavailable {
                        reason:
                            "git repository detected (.git present) but git binary is unavailable"
                                .to_owned(),
                    })
                } else {
                    Ok(None)
                }
            }
            Err(GitRunError::TimedOut { timeout_secs }) => {
                Err(ArlogError::WorkspaceStateUnavailable {
                    reason: format!("git probe exceeded timeout of {timeout_secs}s"),
                })
            }
            Err(GitRunError::StdoutOverflow { max_bytes }) => {
                Err(ArlogError::WorkspaceStateUnavailable {
                    reason: format!("git stdout exceeded limit of {max_bytes} bytes"),
                })
            }
            Err(GitRunError::Unavailable(reason)) => {
                Err(ArlogError::WorkspaceStateUnavailable { reason })
            }
        }
    }

    fn resolve_head_sha(&self) -> Result<Option<String>, ArlogError> {
        let rev = self
            .run_git(&["rev-parse", "--verify", "-q", "HEAD"])
            .map_err(git_err_to_unavailable)?;
        if rev.exit_code == 0 {
            let sha = std::str::from_utf8(&rev.stdout)
                .map_err(|_| ArlogError::WorkspaceStateUnavailable {
                    reason: "git HEAD commit SHA is not valid UTF-8".to_owned(),
                })?
                .trim()
                .to_owned();
            if !((sha.len() == 40 || sha.len() == 64) && is_lowercase_hex(&sha)) {
                return Err(ArlogError::WorkspaceStateUnavailable {
                    reason: "git HEAD commit SHA has unexpected format".to_owned(),
                });
            }
            return Ok(Some(sha));
        }

        // Distinguish clean unborn HEAD (fresh `git init` before first commit) from corrupt repo.
        let sym = self
            .run_git(&["symbolic-ref", "--quiet", "HEAD"])
            .map_err(git_err_to_unavailable)?;
        if sym.exit_code == 0 {
            return Ok(None);
        }

        let stderr = String::from_utf8_lossy(&rev.stderr);
        Err(ArlogError::WorkspaceStateUnavailable {
            reason: format!(
                "failed to resolve git HEAD (exit {}): {}",
                rev.exit_code,
                stderr.trim()
            ),
        })
    }
    fn run_git_in(
        &self,
        dir: &Path,
        args: &[&str],
    ) -> Result<process::GitCommandOutput, GitRunError> {
        run_git_bounded(
            &self.git_bin,
            dir,
            args,
            self.probe_timeout_secs,
            MAX_GIT_STDOUT_BYTES,
            MAX_GIT_STDERR_BYTES,
        )
    }

    fn probe_submodules(
        &self,
        git_toplevel: &Path,
        entries: &[porcelain::PorcelainEntry],
    ) -> Result<(Vec<String>, bool, Vec<String>), ArlogError> {
        let has_gitmodules = std::fs::symlink_metadata(git_toplevel.join(".gitmodules")).is_ok();
        let has_dir_entry = !has_gitmodules
            && entries.iter().any(|e| {
                std::str::from_utf8(&e.path)
                    .ok()
                    .and_then(|s| std::fs::symlink_metadata(git_toplevel.join(s)).ok())
                    .is_some_and(|m| m.file_type().is_dir())
            });
        if !has_gitmodules && !has_dir_entry {
            return Ok((Vec::new(), false, Vec::new()));
        }

        let out = self
            .run_git(&["submodule", "status", "--recursive"])
            .map_err(git_err_to_unavailable)?;
        if out.exit_code != 0 {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: format!(
                    "git submodule status failed (exit {}): {}",
                    out.exit_code,
                    stderr.trim()
                ),
            });
        }

        let text = String::from_utf8_lossy(&out.stdout);
        let mut raw_lines: Vec<String> = text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect();
        raw_lines.sort();
        let mut truncated_paths: Vec<String> = Vec::new();
        let mut truncated = raw_lines.len() > MAX_GIT_SUBMODULES;
        if truncated {
            for overflow in raw_lines
                .iter()
                .skip(MAX_GIT_SUBMODULES)
                .take(crate::core::domain::MAX_DIGEST_TRUNCATED_PATHS)
            {
                if let Some(sub_rel) = parse_submodule_status_path(overflow) {
                    truncated_paths.push(sub_rel.to_owned());
                }
            }
            raw_lines.truncate(MAX_GIT_SUBMODULES);
        }

        let canonical_toplevel =
            std::fs::canonicalize(git_toplevel).unwrap_or_else(|_| git_toplevel.to_path_buf());
        let mut enriched = Vec::with_capacity(raw_lines.len());
        for line in raw_lines {
            let mut full_entry = line.clone();
            if let Some(sub_rel) = parse_submodule_status_path(&line) {
                let sub_path = git_toplevel.join(sub_rel);
                if let Ok(canon_sub) = std::fs::canonicalize(&sub_path)
                    && canon_sub.starts_with(&canonical_toplevel)
                    && canon_sub.is_dir()
                {
                    let untracked_flag = match self.untracked_policy {
                        UntrackedPolicy::IncludeContent | UntrackedPolicy::NamesOnly => {
                            "--untracked-files=all"
                        }
                        UntrackedPolicy::Ignore => "--untracked-files=no",
                    };
                    let sub_status = self
                        .run_git_in(
                            &canon_sub,
                            &["status", "--porcelain=v1", "-z", untracked_flag],
                        )
                        .map_err(git_err_to_unavailable)?;
                    if sub_status.exit_code != 0 {
                        let stderr = String::from_utf8_lossy(&sub_status.stderr);
                        return Err(ArlogError::WorkspaceStateUnavailable {
                            reason: format!(
                                "submodule `{sub_rel}` git status failed (exit {}): {}",
                                sub_status.exit_code,
                                stderr.trim()
                            ),
                        });
                    }
                    if !sub_status.stdout.is_empty() {
                        let sub_entries = parse_porcelain_v1_z(&sub_status.stdout)?;
                        let sub_staged = if has_staged_changes(&sub_entries) {
                            let st = self
                                .run_git_in(&canon_sub, &["diff", "--cached", "--raw", "-z"])
                                .map_err(git_err_to_unavailable)?;
                            if st.exit_code == 0 {
                                st.stdout
                            } else {
                                Vec::new()
                            }
                        } else {
                            Vec::new()
                        };
                        let sub_digest = compute_working_tree_digest(&DigestInputs {
                            git_toplevel: &canon_sub,
                            head_sha: None,
                            untracked_policy: self.untracked_policy,
                            staged_raw: &sub_staged,
                            entries: &sub_entries,
                            tracked_symlinks: &[],
                            tracked_symlinks_truncated: false,
                            submodule_lines: &[],
                            submodules_truncated: false,
                            submodule_truncated_paths: &[],
                            extra_watched_paths: &[],
                            caps: self.caps,
                        })?;
                        if sub_digest.truncated {
                            truncated = true;
                            if sub_digest.truncated_paths.is_empty() {
                                if truncated_paths.len()
                                    < crate::core::domain::MAX_DIGEST_TRUNCATED_PATHS
                                {
                                    truncated_paths.push(sub_rel.to_owned());
                                }
                            } else {
                                for p in &sub_digest.truncated_paths {
                                    if truncated_paths.len()
                                        >= crate::core::domain::MAX_DIGEST_TRUNCATED_PATHS
                                    {
                                        break;
                                    }
                                    truncated_paths.push(format!("{sub_rel}/{p}"));
                                }
                            }
                        }
                        full_entry.push_str(" dirty:");
                        full_entry.push_str(&sub_digest.digest);
                    }
                }
            }
            enriched.push(full_entry);
        }

        Ok((enriched, truncated, truncated_paths))
    }

    fn collect_tracked_symlinks(&self) -> Result<(Vec<String>, bool), ArlogError> {
        let ls = self
            .run_git(&["ls-files", "--stage", "-z"])
            .map_err(git_err_to_unavailable)?;
        if ls.exit_code != 0 {
            let stderr = String::from_utf8_lossy(&ls.stderr);
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: format!(
                    "git ls-files failed (exit {}): {}",
                    ls.exit_code,
                    stderr.trim()
                ),
            });
        }
        let mut symlinks: BTreeSet<String> = BTreeSet::new();
        let mut truncated = false;
        for rec in ls.stdout.split(|&b| b == 0) {
            if !rec.starts_with(b"120000 ") {
                continue;
            }
            let Some(tab_pos) = rec.iter().position(|&b| b == b'\t') else {
                continue;
            };
            let Some(path_bytes) = rec.get(tab_pos.saturating_add(1)..) else {
                continue;
            };
            let Ok(rel_str) = std::str::from_utf8(path_bytes) else {
                continue;
            };
            if rel_str.is_empty() || rel_str.contains("..") {
                continue;
            }
            if symlinks.len() >= MAX_GIT_HASH_FILES {
                truncated = true;
                break;
            }
            symlinks.insert(rel_str.to_owned());
        }
        Ok((symlinks.into_iter().collect(), truncated))
    }

    fn arlog_rel_prefix(&self, git_toplevel: &Path) -> String {
        let canon_top =
            std::fs::canonicalize(git_toplevel).unwrap_or_else(|_| git_toplevel.to_path_buf());
        let canon_ws = std::fs::canonicalize(&self.workspace_root)
            .unwrap_or_else(|_| self.workspace_root.clone());
        let rel_ws = canon_ws
            .strip_prefix(&canon_top)
            .ok()
            .filter(|p| !p.as_os_str().is_empty());
        match rel_ws {
            Some(rel) => {
                let mut parts = Vec::new();
                for comp in rel.components() {
                    if let std::path::Component::Normal(seg) = comp {
                        parts.push(seg.to_string_lossy().into_owned());
                    }
                }
                if parts.is_empty() {
                    ".arlog".to_owned()
                } else {
                    format!("{}/.arlog", parts.join("/"))
                }
            }
            None => ".arlog".to_owned(),
        }
    }

    pub fn capture_live_workspace_audit(&self) -> Result<LiveWorkspaceAudit, ArlogError> {
        let Some(git_toplevel) = self.resolve_toplevel()? else {
            return Ok(LiveWorkspaceAudit {
                git_state: GitStateBinding::NotAGitRepo,
                external_symlinks: Vec::new(),
            });
        };

        let head_sha = self.resolve_head_sha()?;

        let untracked_flag = match self.untracked_policy {
            UntrackedPolicy::IncludeContent | UntrackedPolicy::NamesOnly => "--untracked-files=all",
            UntrackedPolicy::Ignore => "--untracked-files=no",
        };
        let status_out = self
            .run_git(&["status", "--porcelain=v1", "-z", untracked_flag])
            .map_err(git_err_to_unavailable)?;
        if status_out.exit_code != 0 {
            let stderr = String::from_utf8_lossy(&status_out.stderr);
            return Err(ArlogError::WorkspaceStateUnavailable {
                reason: format!(
                    "git status failed (exit {}): {}",
                    status_out.exit_code,
                    stderr.trim()
                ),
            });
        }

        let mut entries = parse_porcelain_v1_z(&status_out.stdout)?;
        let arlog_rel = self.arlog_rel_prefix(&git_toplevel);
        entries.retain(|entry| !is_workspace_arlog_entry(entry, &arlog_rel));
        let is_dirty = !entries.is_empty();

        let staged_raw = if has_staged_changes(&entries) {
            let staged_args: &[&str] = if head_sha.is_some() {
                &["diff", "--cached", "--raw", "-z"]
            } else {
                &["ls-files", "--stage", "-z"]
            };
            let staged_out = self.run_git(staged_args).map_err(git_err_to_unavailable)?;
            if staged_out.exit_code != 0 {
                let stderr = String::from_utf8_lossy(&staged_out.stderr);
                return Err(ArlogError::WorkspaceStateUnavailable {
                    reason: format!(
                        "git staged index inspection failed (exit {}): {}",
                        staged_out.exit_code,
                        stderr.trim()
                    ),
                });
            }
            staged_out.stdout
        } else {
            Vec::new()
        };

        let (tracked_symlinks, tracked_symlinks_truncated) = self.collect_tracked_symlinks()?;
        let (submodule_lines, submodules_truncated, submodule_truncated_paths) =
            self.probe_submodules(&git_toplevel, &entries)?;

        let digest_res = compute_working_tree_digest(&DigestInputs {
            git_toplevel: &git_toplevel,
            head_sha: head_sha.as_deref(),
            untracked_policy: self.untracked_policy,
            staged_raw: &staged_raw,
            entries: &entries,
            tracked_symlinks: &tracked_symlinks,
            tracked_symlinks_truncated,
            submodule_lines: &submodule_lines,
            submodules_truncated,
            submodule_truncated_paths: &submodule_truncated_paths,
            extra_watched_paths: &self.extra_watched_paths,
            caps: self.caps,
        })?;

        Ok(LiveWorkspaceAudit {
            git_state: GitStateBinding::Git {
                head_sha,
                is_dirty,
                working_tree_digest: digest_res.digest,
                untracked_policy: self.untracked_policy,
                digest_truncated: digest_res.truncated,
                mutated_during_proof: false,
                truncation_reasons: digest_res.truncation_reasons,
                truncated_paths: digest_res.truncated_paths,
            },
            external_symlinks: digest_res.external_symlinks,
        })
    }
}

impl WorkspaceStateProvider for GitWorkspaceStateProvider {
    fn capture_workspace_state(&self) -> Result<GitStateBinding, ArlogError> {
        self.capture_live_workspace_audit().map(|a| a.git_state)
    }
}

fn parse_submodule_status_path(line: &str) -> Option<&str> {
    // `git submodule status` format: "<prefix-char><sha> <path>[ (<describe>)]"
    let after_prefix = line.get(1..)?;
    let space_pos = after_prefix.find(' ')?;
    let rest = after_prefix.get(space_pos.saturating_add(1)..)?;
    let path = match rest.rfind(" (") {
        Some(idx) => rest.get(..idx)?,
        None => rest,
    };
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.contains("..") || trimmed.starts_with('/') {
        None
    } else {
        Some(trimmed)
    }
}

fn has_dot_git_upward(start: &Path) -> bool {
    let mut cur: Option<&Path> = Some(start);
    for _ in 0..=MAX_GIT_DIR_WALK_DEPTH {
        let Some(dir) = cur else {
            break;
        };
        if std::fs::symlink_metadata(dir.join(".git")).is_ok() {
            return true;
        }
        cur = dir.parent();
    }
    false
}

fn bytes_to_path_buf(raw: &[u8]) -> Result<PathBuf, ArlogError> {
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        Ok(PathBuf::from(OsStr::from_bytes(raw)))
    }
    #[cfg(not(unix))]
    {
        std::str::from_utf8(raw).map(PathBuf::from).map_err(|_| {
            ArlogError::WorkspaceStateUnavailable {
                reason: "git toplevel path is not valid UTF-8 on this platform".to_owned(),
            }
        })
    }
}

fn is_workspace_arlog_entry(entry: &porcelain::PorcelainEntry, arlog_rel: &str) -> bool {
    let arlog_bytes = arlog_rel.as_bytes();
    let is_under_arlog = entry.path == arlog_bytes
        || (entry.path.starts_with(arlog_bytes)
            && entry.path.get(arlog_bytes.len()) == Some(&b'/'));
    if !is_under_arlog {
        return false;
    }
    // Always exclude `.arlog/lock` (mandatory LockFileEx on Windows prevents reading it while
    // `with_write_tx` holds the exclusive lock) and exclude untracked `.arlog/` ledger files
    // when the repository has not added `.arlog/` to `.gitignore`.
    let rest = entry
        .path
        .get(arlog_bytes.len().saturating_add(1)..)
        .unwrap_or(&[]);
    entry.is_untracked() || rest == b"lock"
}

fn git_err_to_unavailable(err: GitRunError) -> ArlogError {
    match err {
        GitRunError::BinaryNotFound => ArlogError::WorkspaceStateUnavailable {
            reason: "git binary is unavailable".to_owned(),
        },
        GitRunError::TimedOut { timeout_secs } => ArlogError::WorkspaceStateUnavailable {
            reason: format!("git probe exceeded timeout of {timeout_secs}s"),
        },
        GitRunError::StdoutOverflow { max_bytes } => ArlogError::WorkspaceStateUnavailable {
            reason: format!("git stdout exceeded limit of {max_bytes} bytes"),
        },
        GitRunError::Unavailable(reason) => ArlogError::WorkspaceStateUnavailable { reason },
    }
}
