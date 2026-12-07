use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};

const GIT_SAFE_ENV_ALLOWLIST: &[&str] = &[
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

const READ_CHUNK_BYTES: usize = 8_192;
const POLL_INTERVAL_MS: u64 = 10;
const TIMEOUT_GRACE_MS: u64 = 250;

pub(crate) struct GitCommandOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

pub(crate) enum GitRunError {
    BinaryNotFound,
    Unavailable(String),
}

struct GitProcessGuard {
    child: Child,
    reaped: bool,
    group_killed: bool,
    #[cfg(not(unix))]
    cached_status: Option<ExitStatus>,
}

impl GitProcessGuard {
    fn new(child: Child) -> Self {
        Self {
            child,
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

impl Drop for GitProcessGuard {
    fn drop(&mut self) {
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

pub(crate) fn run_git_bounded(
    git_bin: &str,
    workspace_root: &Path,
    args: &[&str],
    timeout_secs: u64,
    max_stdout_bytes: usize,
    max_stderr_bytes: usize,
) -> Result<GitCommandOutput, GitRunError> {
    let mut child = {
        let mut cmd = Command::new(git_bin);
        cmd.args(args)
            .current_dir(workspace_root)
            .env_clear()
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("GIT_TERMINAL_PROMPT", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        for key in GIT_SAFE_ENV_ALLOWLIST {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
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

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| GitRunError::Unavailable("failed to attach git stdout pipe".to_owned()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| GitRunError::Unavailable("failed to attach git stderr pipe".to_owned()))?;

    let mut guard = GitProcessGuard::new(child);
    let stdout_overflow = Arc::new(AtomicBool::new(false));
    let stderr_overflow = Arc::new(AtomicBool::new(false));

    let stdout_flag = Arc::clone(&stdout_overflow);
    let stdout_handle = thread::Builder::new()
        .name("arlog-git-stdout".to_owned())
        .spawn(move || read_pipe_bounded(stdout_pipe, max_stdout_bytes, &stdout_flag, true))
        .map_err(|err| GitRunError::Unavailable(format!("spawn git stdout reader: {err}")))?;

    let stderr_flag = Arc::clone(&stderr_overflow);
    let stderr_handle = thread::Builder::new()
        .name("arlog-git-stderr".to_owned())
        .spawn(move || read_pipe_bounded(stderr_pipe, max_stderr_bytes, &stderr_flag, false))
        .map_err(|err| GitRunError::Unavailable(format!("spawn git stderr reader: {err}")))?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let poll_interval = Duration::from_millis(POLL_INTERVAL_MS);

    loop {
        if stdout_overflow.load(Ordering::Acquire) {
            guard.kill_group_hard();
            let _ = guard.reap_blocking();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(GitRunError::Unavailable(format!(
                "git stdout exceeded limit of {max_stdout_bytes} bytes"
            )));
        }

        match guard.poll_exited_unreaped() {
            Ok(true) => {
                guard.kill_group_hard();
                let status = guard.reap_blocking();
                let (stdout, out_overflowed) = stdout_handle.join().unwrap_or_default();
                let (stderr, _) = stderr_handle.join().unwrap_or_default();
                if out_overflowed || stdout_overflow.load(Ordering::Acquire) {
                    return Err(GitRunError::Unavailable(format!(
                        "git stdout exceeded limit of {max_stdout_bytes} bytes"
                    )));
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
                    guard.kill_group_term();
                    let grace_deadline = Instant::now() + Duration::from_millis(TIMEOUT_GRACE_MS);
                    while Instant::now() < grace_deadline {
                        if matches!(guard.poll_exited_unreaped(), Ok(true)) {
                            break;
                        }
                        thread::sleep(poll_interval);
                    }
                    guard.kill_group_hard();
                    let _ = guard.reap_blocking();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(GitRunError::Unavailable(format!(
                        "git probe exceeded timeout of {timeout_secs}s"
                    )));
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(remaining.min(poll_interval));
            }
            Err(err) => {
                guard.kill_group_hard();
                let _ = guard.reap_blocking();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(GitRunError::Unavailable(format!(
                    "failed waiting on git probe: {err}"
                )));
            }
        }
    }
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
