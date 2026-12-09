mod digest;
mod porcelain;
mod process;
pub mod sync_transport;

pub use sync_transport::{GitRefSyncTransport, redact_credentials_in_text, redact_remote_url};

use std::path::{Path, PathBuf};

use crate::core::domain::{
    GIT_PROBE_TIMEOUT_SECS, GitStateBinding, MAX_GIT_STDERR_BYTES, MAX_GIT_STDOUT_BYTES,
    UntrackedPolicy, is_lowercase_hex,
};
use crate::core::ports::WorkspaceStateProvider;
use crate::error::ArlogError;

use digest::{DigestCaps, compute_working_tree_digest};
use porcelain::{has_staged_changes, parse_porcelain_v1_z};
use process::{GitRunError, run_git_bounded};

const MAX_GIT_DIR_WALK_DEPTH: usize = 64;

#[derive(Debug, Clone)]
pub struct GitWorkspaceStateProvider {
    workspace_root: PathBuf,
    untracked_policy: UntrackedPolicy,
    git_bin: String,
    probe_timeout_secs: u64,
    caps: DigestCaps,
}

impl GitWorkspaceStateProvider {
    pub fn new(workspace_root: impl Into<PathBuf>, untracked_policy: UntrackedPolicy) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            untracked_policy,
            git_bin: "git".to_owned(),
            probe_timeout_secs: GIT_PROBE_TIMEOUT_SECS,
            caps: DigestCaps::default(),
        }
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
}

impl WorkspaceStateProvider for GitWorkspaceStateProvider {
    fn capture_workspace_state(&self) -> Result<GitStateBinding, ArlogError> {
        let Some(git_toplevel) = self.resolve_toplevel()? else {
            return Ok(GitStateBinding::NotAGitRepo);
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

        let entries = parse_porcelain_v1_z(&status_out.stdout)?;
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

        let (working_tree_digest, digest_truncated) = compute_working_tree_digest(
            &git_toplevel,
            head_sha.as_deref(),
            self.untracked_policy,
            &staged_raw,
            &entries,
            self.caps,
        )?;

        Ok(GitStateBinding::Git {
            head_sha,
            is_dirty,
            working_tree_digest,
            untracked_policy: self.untracked_policy,
            digest_truncated,
            mutated_during_proof: false,
        })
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
