use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};

pub(crate) const GIT_SAFE_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "USERPROFILE",
    "SYSTEMROOT",
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_CONFIG_HOME",
];

pub(crate) const GIT_SYNC_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "USERPROFILE",
    "SYSTEMROOT",
    "TMPDIR",
    "TEMP",
    "TMP",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "SSH_AUTH_SOCK",
    "SSH_AGENT_PID",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "all_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "GIT_SSL_CAINFO",
    "GIT_SSL_CAPATH",
];

const READ_CHUNK_BYTES: usize = 16_384;
const WRITE_CHUNK_BYTES: usize = 65_536;
const POLL_INTERVAL_MS: u64 = 10;
const TIMEOUT_GRACE_MS: u64 = 250;

/// Hardening `-c` flags prepended to every git subprocess so repository-local
/// `.git/config` cannot execute arbitrary code via fsmonitor, hooks, or `ext::` protocol.
pub(crate) const GIT_HARDENING_FLAGS: &[&str] = &[
    "-c",
    "core.fsmonitor=false",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "protocol.ext.allow=never",
];

pub(crate) struct GitCommandOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub(crate) enum GitRunError {
    BinaryNotFound,
    TimedOut { timeout_secs: u64 },
    StdoutOverflow { max_bytes: usize },
    Unavailable(String),
}

struct GitProcessGuard<'a> {
    child: Child,
    stop_stdin: &'a AtomicBool,
    reaped: bool,
    group_killed: bool,
    #[cfg(not(unix))]
    cached_status: Option<ExitStatus>,
}

impl<'a> GitProcessGuard<'a> {
    fn new(child: Child, stop_stdin: &'a AtomicBool) -> Self {
        Self {
            child,
            stop_stdin,
            reaped: false,
            group_killed: false,
            #[cfg(not(unix))]
            cached_status: None,
        }
    }

    fn poll_exited_unreaped(&mut self) -> io::Result<bool> {
        if self.reaped {
            return Ok(true);
        }
        #[cfg(unix)]
        {
            let Ok(raw_pid) = i32::try_from(self.child.id()) else {
                return Ok(true);
            };
            let Some(pid) = rustix::process::Pid::from_raw(raw_pid) else {
                return Ok(true);
            };
            let opts = rustix::process::WaitIdOptions::EXITED
                | rustix::process::WaitIdOptions::NOHANG
                | rustix::process::WaitIdOptions::NOWAIT;
            match rustix::process::waitid(rustix::process::WaitId::Pid(pid), opts) {
                Ok(Some(_)) => Ok(true),
                Ok(None) => Ok(false),
                Err(rustix::io::Errno::INTR) => Ok(false),
                Err(err) => Err(io::Error::from_raw_os_error(err.raw_os_error())),
            }
        }
        #[cfg(not(unix))]
        {
            if self.cached_status.is_some() {
                return Ok(true);
            }
            if let Some(status) = self.child.try_wait()? {
                self.cached_status = Some(status);
                self.reaped = true;
                return Ok(true);
            }
            Ok(false)
        }
    }

    fn reap_blocking(&mut self) -> Option<ExitStatus> {
        #[cfg(not(unix))]
        if let Some(status) = self.cached_status.take() {
            return Some(status);
        }
        if self.reaped {
            return None;
        }
        let status = self.child.wait().ok();
        self.reaped = true;
        status
    }

    fn kill_group_term(&self) {
        #[cfg(unix)]
        {
            if let Ok(raw_pid) = i32::try_from(self.child.id())
                && let Some(pid) = rustix::process::Pid::from_raw(raw_pid)
            {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::TERM);
            }
        }
        #[cfg(not(unix))]
        {
            let _ = self.child.id();
        }
    }

    fn kill_group_hard(&mut self) {
        self.stop_stdin.store(true, Ordering::Release);
        #[cfg(unix)]
        {
            if !self.reaped
                && let Ok(raw_pid) = i32::try_from(self.child.id())
                && let Some(pid) = rustix::process::Pid::from_raw(raw_pid)
            {
                let _ = rustix::process::kill_process_group(pid, rustix::process::Signal::KILL);
            }
        }
        #[cfg(not(unix))]
        {
            if !self.reaped {
                let _ = self.child.kill();
            }
        }
        self.group_killed = true;
    }
}

impl Drop for GitProcessGuard<'_> {
    fn drop(&mut self) {
        self.stop_stdin.store(true, Ordering::Release);
        if !self.group_killed {
            self.kill_group_hard();
        }
        if !self.reaped {
            let _ = self.child.wait();
            self.reaped = true;
        }
    }
}

fn read_pipe_bounded<R: Read>(
    mut reader: R,
    max_bytes: usize,
    overflow_flag: &AtomicBool,
    fail_on_overflow: bool,
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    let mut overflowed = false;

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let Some(slice) = chunk.get(..n) else {
                    break;
                };
                let remaining = max_bytes.saturating_sub(out.len());
                if slice.len() <= remaining {
                    out.extend_from_slice(slice);
                } else {
                    if remaining > 0
                        && let Some(head) = slice.get(..remaining)
                    {
                        out.extend_from_slice(head);
                    }
                    overflowed = true;
                    if fail_on_overflow {
                        overflow_flag.store(true, Ordering::Release);
                        break;
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    (out, overflowed)
}

fn write_pipe_chunked<W: Write>(mut writer: W, bytes: &[u8], stop_flag: &AtomicBool) {
    let mut offset = 0usize;
    while offset < bytes.len() && !stop_flag.load(Ordering::Acquire) {
        let end = offset.saturating_add(WRITE_CHUNK_BYTES).min(bytes.len());
        let Some(chunk) = bytes.get(offset..end) else {
            break;
        };
        match writer.write(chunk) {
            Ok(0) => break,
            Ok(n) => {
                offset = offset.saturating_add(n);
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let _ = writer.flush();
}

pub(crate) fn run_git_bounded(
    git_bin: &str,
    workspace_root: &Path,
    args: &[&str],
    timeout_secs: u64,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<GitCommandOutput, GitRunError> {
    run_git_bounded_with_options(
        git_bin,
        workspace_root,
        args,
        None,
        GIT_SAFE_ENV_ALLOWLIST,
        &[],
        Duration::from_secs(timeout_secs),
        timeout_secs,
        max_stdout_bytes,
        max_stderr_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_git_bounded_with_options(
    git_bin: &str,
    workspace_root: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    env_allowlist: &[&str],
    extra_env: &[(&str, &str)],
    timeout: Duration,
    reported_timeout_secs: u64,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<GitCommandOutput, GitRunError> {
    if timeout.is_zero() {
        return Err(GitRunError::TimedOut {
            timeout_secs: reported_timeout_secs,
        });
    }

    let mut child = {
        let mut cmd = Command::new(git_bin);
        cmd.args(GIT_HARDENING_FLAGS)
            .args(args)
            .current_dir(workspace_root)
            .env_clear()
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(if stdin_bytes.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        for key in env_allowlist {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        cmd.spawn().map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                GitRunError::BinaryNotFound
            } else {
                GitRunError::Unavailable(format!("failed to spawn git: {err}"))
            }
        })?
    };

    let stdin_pipe = if stdin_bytes.is_some() {
        Some(child.stdin.take().ok_or_else(|| {
            GitRunError::Unavailable("failed to attach git stdin pipe".to_owned())
        })?)
    } else {
        None
    };
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| GitRunError::Unavailable("failed to attach git stdout pipe".to_owned()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| GitRunError::Unavailable("failed to attach git stderr pipe".to_owned()))?;

    let stdout_overflow = AtomicBool::new(false);
    let stderr_overflow = AtomicBool::new(false);
    let stop_stdin = AtomicBool::new(false);

    // Construct `GitProcessGuard` INSIDE `thread::scope` so that if any subsequent
    // `spawn_scoped` fails, `guard`'s `Drop` kills and reaps the child (closing all pipes)
    // BEFORE `thread::scope` joins already-spawned reader/writer threads.
    thread::scope(|scope| {
        let mut guard = GitProcessGuard::new(child, &stop_stdin);

        let stdin_handle = match (stdin_pipe, stdin_bytes) {
            (Some(pipe), Some(bytes)) => Some(
                thread::Builder::new()
                    .name("arlog-git-stdin".to_owned())
                    .spawn_scoped(scope, || write_pipe_chunked(pipe, bytes, &stop_stdin))
                    .map_err(|err| {
                        GitRunError::Unavailable(format!("spawn git stdin writer: {err}"))
                    })?,
            ),
            _ => None,
        };

        let stdout_handle = thread::Builder::new()
            .name("arlog-git-stdout".to_owned())
            .spawn_scoped(scope, || {
                read_pipe_bounded(stdout_pipe, max_stdout_bytes, &stdout_overflow, true)
            })
            .map_err(|err| GitRunError::Unavailable(format!("spawn git stdout reader: {err}")))?;

        let stderr_handle = thread::Builder::new()
            .name("arlog-git-stderr".to_owned())
            .spawn_scoped(scope, || {
                read_pipe_bounded(stderr_pipe, max_stderr_bytes, &stderr_overflow, false)
            })
            .map_err(|err| GitRunError::Unavailable(format!("spawn git stderr reader: {err}")))?;

        let deadline = Instant::now() + timeout;
        let poll_interval = Duration::from_millis(POLL_INTERVAL_MS);

        loop {
            if stdout_overflow.load(Ordering::Acquire) {
                guard.kill_group_hard();
                let _ = guard.reap_blocking();
                if let Some(h) = stdin_handle {
                    let _ = h.join();
                }
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(GitRunError::StdoutOverflow {
                    max_bytes: max_stdout_bytes,
                });
            }

            match guard.poll_exited_unreaped() {
                Ok(true) => {
                    guard.kill_group_hard();
                    let status = guard.reap_blocking();
                    if let Some(h) = stdin_handle {
                        let _ = h.join();
                    }
                    let (stdout, out_overflowed) = stdout_handle.join().unwrap_or_default();
                    let (stderr, _) = stderr_handle.join().unwrap_or_default();
                    if out_overflowed || stdout_overflow.load(Ordering::Acquire) {
                        return Err(GitRunError::StdoutOverflow {
                            max_bytes: max_stdout_bytes,
                        });
                    }
                    let exit_code = status.map(status_to_exit_code).unwrap_or(1);
                    return Ok(GitCommandOutput {
                        exit_code,
                        stdout,
                        stderr,
                    });
                }
                Ok(false) => {
                    let now = Instant::now();
                    if now >= deadline {
                        stop_stdin.store(true, Ordering::Release);
                        guard.kill_group_term();
                        let grace_deadline =
                            Instant::now() + Duration::from_millis(TIMEOUT_GRACE_MS);
                        while Instant::now() < grace_deadline {
                            if matches!(guard.poll_exited_unreaped(), Ok(true)) {
                                break;
                            }
                            thread::sleep(poll_interval);
                        }
                        guard.kill_group_hard();
                        let _ = guard.reap_blocking();
                        if let Some(h) = stdin_handle {
                            let _ = h.join();
                        }
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(GitRunError::TimedOut {
                            timeout_secs: reported_timeout_secs,
                        });
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    thread::sleep(remaining.min(poll_interval));
                }
                Err(err) => {
                    guard.kill_group_hard();
                    let _ = guard.reap_blocking();
                    if let Some(h) = stdin_handle {
                        let _ = h.join();
                    }
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(GitRunError::Unavailable(format!(
                        "failed waiting on git process: {err}"
                    )));
                }
            }
        }
    })
}

fn status_to_exit_code(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    if let Some(sig) = status.signal() {
        return 128_i32.saturating_add(sig);
    }
    1
}
