use std::io::{self, Read};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::core::domain::{ProofEnvPolicy, ProofExecutionResult, ProofSandboxConfig};
use crate::core::ports::Redactor;
use crate::error::ArlogError;

use super::capture::BoundedCapture;
use super::{CAPTURE_READ_CHUNK_BYTES, POLL_INTERVAL_MS, POST_EXIT_DRAIN_MS, TIMEOUT_GRACE_MS};

#[cfg(unix)]
use std::os::unix::process::{CommandExt, ExitStatusExt};

const TIMEOUT_FALLBACK_EXIT_CODE: i32 = 124;

struct ProcessGroupGuard {
    child: Child,
    reaped: bool,
    group_killed: bool,
    #[cfg(not(unix))]
    cached_status: Option<ExitStatus>,
}

impl ProcessGroupGuard {
    fn new(child: Child) -> Self {
        Self {
            child,
            reaped: false,
            group_killed: false,
            #[cfg(not(unix))]
            cached_status: None,
        }
    }

    /// Polls whether the child has exited WITHOUT reaping it on Unix (`WNOWAIT`),
    /// keeping the zombie leader in the process table so its PID/PGID cannot be
    /// reused by the OS before `kill_group_hard()` finishes.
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
            // Fallback direct kill in case the child changed its own PGID before exit.
            if !self.reaped {
                let _ = self.child.kill();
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

impl Drop for ProcessGroupGuard {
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

struct NotifyOnDrop {
    state: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for NotifyOnDrop {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.state;
        let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
        *done = true;
        cvar.notify_all();
    }
}

pub(crate) struct SandboxExecSpec<'a> {
    pub workspace_root: &'a Path,
    pub program: &'a str,
    pub args: &'a [&'a str],
    pub cmd_display: &'a str,
    pub effective_timeout_secs: u64,
    pub max_output_bytes: usize,
    pub green_output_max_bytes: Option<usize>,
    pub proof_env: &'a ProofEnvPolicy,
    pub proof_sandbox: Option<&'a ProofSandboxConfig>,
}

pub(crate) fn run_sandboxed<R: Redactor>(
    spec: &SandboxExecSpec<'_>,
    redactor: &R,
) -> Result<ProofExecutionResult, ArlogError> {
    let started = Instant::now();
    let (mut pipe_reader, pipe_writer) = io::pipe().map_err(|source| ArlogError::Io {
        context: "create proof output pipe",
        source,
    })?;
    let stderr_writer = pipe_writer.try_clone().map_err(|source| ArlogError::Io {
        context: "clone proof pipe writer",
        source,
    })?;

    let resolved_env = spec.proof_env.resolve_allowed_env(
        std::env::vars_os().filter_map(|(k, v)| k.into_string().ok().map(|key| (key, v))),
        cfg!(windows),
    );
    let env_scrubbed = Some(resolved_env.env_scrubbed);
    let env_passed_keys = resolved_env.passed_keys;

    // Scope `Command` so parent write pipe handles drop immediately after `spawn()`.
    let child = {
        let mut cmd = if let Some(sandbox) = spec.proof_sandbox {
            let mut c = Command::new(&sandbox.program);
            c.args(&sandbox.args).arg(spec.program).args(spec.args);
            c
        } else {
            let mut c = Command::new(spec.program);
            c.args(spec.args);
            c
        };
        cmd.current_dir(spec.workspace_root)
            .env_clear()
            .envs(resolved_env.pairs)
            .stdin(Stdio::null())
            .stdout(Stdio::from(pipe_writer))
            .stderr(Stdio::from(stderr_writer));

        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        cmd.spawn()
            .map_err(|err| ArlogError::ProofExecutionFailed {
                cmd: spec.cmd_display.to_owned(),
                reason: if spec.proof_sandbox.is_some() {
                    format!("sandbox wrapper spawn failed (fail-closed): {err}")
                } else {
                    err.to_string()
                },
            })?
    };

    let mut guard = ProcessGroupGuard::new(child);

    let flood_flag = Arc::new(AtomicBool::new(false));
    let reader_state = Arc::new((Mutex::new(false), Condvar::new()));

    let reader_flood = Arc::clone(&flood_flag);
    let reader_notify = Arc::clone(&reader_state);
    let max_output_bytes = spec.max_output_bytes;
    let reader_handle = thread::Builder::new()
        .name("arlog-proof-reader".to_owned())
        .spawn(move || {
            let _notify = NotifyOnDrop {
                state: reader_notify,
            };
            let mut capture = BoundedCapture::new(max_output_bytes);
            let mut buf = Zeroizing::new([0u8; CAPTURE_READ_CHUNK_BYTES]);
            loop {
                match pipe_reader.read(&mut *buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Some(chunk) = buf.get(..n)
                            && !capture.push_chunk(chunk)
                        {
                            reader_flood.store(true, Ordering::Release);
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            capture
        })
        .map_err(|source| ArlogError::Io {
            context: "spawn proof output reader thread",
            source,
        })?;

    let deadline = Instant::now() + Duration::from_secs(spec.effective_timeout_secs);
    let poll_interval = Duration::from_millis(POLL_INTERVAL_MS);

    loop {
        if flood_flag.load(Ordering::Acquire) {
            return abort_on_flood(&mut guard, reader_handle, spec.cmd_display);
        }

        match guard.poll_exited_unreaped() {
            Ok(true) => {
                wait_reader_bounded(&reader_state, Duration::from_millis(POST_EXIT_DRAIN_MS));
                // Leader is still an unreaped zombie on Unix, so PGID is kernel-pinned.
                guard.kill_group_hard();
                let status = guard.reap_blocking();
                let capture = join_reader(reader_handle, spec.max_output_bytes);
                if capture.flood_exceeded() || flood_flag.load(Ordering::Acquire) {
                    return Err(flood_error(spec.cmd_display));
                }
                let exit_code = status.map(status_to_exit_code).unwrap_or(1);
                let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                let effective_cap = if exit_code == 0 {
                    spec.green_output_max_bytes
                        .unwrap_or(spec.max_output_bytes)
                        .min(spec.max_output_bytes)
                } else {
                    spec.max_output_bytes
                };
                let (output_snippet, truncated, output_bytes, output_blake3) =
                    capture.finalize(redactor, effective_cap);
                return Ok(ProofExecutionResult {
                    exit_code,
                    output_snippet,
                    timed_out: false,
                    truncated,
                    duration_ms,
                    output_bytes,
                    output_blake3,
                    env_scrubbed,
                    env_passed_keys,
                });
            }
            Ok(false) => {
                let now = Instant::now();
                if now >= deadline {
                    return handle_timeout(
                        &mut guard,
                        &flood_flag,
                        reader_handle,
                        spec.cmd_display,
                        spec.max_output_bytes,
                        started,
                        redactor,
                        env_scrubbed,
                        env_passed_keys,
                    );
                }
                let remaining = deadline.saturating_duration_since(now);
                sleep_or_wake_on_reader(&reader_state, remaining.min(poll_interval));
            }
            Err(source) => {
                guard.kill_group_hard();
                let _ = guard.reap_blocking();
                let _ = reader_handle.join();
                return Err(ArlogError::Io {
                    context: "wait for proof child process",
                    source,
                });
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_timeout<R: Redactor>(
    guard: &mut ProcessGroupGuard,
    flood_flag: &AtomicBool,
    reader_handle: thread::JoinHandle<BoundedCapture>,
    cmd_display: &str,
    max_output_bytes: usize,
    started: Instant,
    redactor: &R,
    env_scrubbed: Option<bool>,
    env_passed_keys: Vec<String>,
) -> Result<ProofExecutionResult, ArlogError> {
    guard.kill_group_term();
    let grace_deadline = Instant::now() + Duration::from_millis(TIMEOUT_GRACE_MS);
    let poll_interval = Duration::from_millis(POLL_INTERVAL_MS);

    while Instant::now() < grace_deadline {
        if flood_flag.load(Ordering::Acquire) {
            return abort_on_flood(guard, reader_handle, cmd_display);
        }
        match guard.poll_exited_unreaped() {
            Ok(true) => break,
            Ok(false) => {
                let remaining = grace_deadline.saturating_duration_since(Instant::now());
                thread::sleep(remaining.min(poll_interval));
            }
            Err(_) => break,
        }
    }

    // Leader has not yet been reaped on Unix, so PGID is still pinned during SIGKILL.
    guard.kill_group_hard();
    let final_status = guard.reap_blocking();
    let capture = join_reader(reader_handle, max_output_bytes);
    if capture.flood_exceeded() || flood_flag.load(Ordering::Acquire) {
        return Err(flood_error(cmd_display));
    }
    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let (output_snippet, truncated, output_bytes, output_blake3) =
        capture.finalize(redactor, max_output_bytes);
    let raw_code = final_status
        .map(status_to_exit_code)
        .unwrap_or(TIMEOUT_FALLBACK_EXIT_CODE);
    let exit_code = if raw_code == 0 {
        TIMEOUT_FALLBACK_EXIT_CODE
    } else {
        raw_code
    };

    Ok(ProofExecutionResult {
        exit_code,
        output_snippet,
        timed_out: true,
        truncated,
        duration_ms,
        output_bytes,
        output_blake3,
        env_scrubbed,
        env_passed_keys,
    })
}

fn abort_on_flood(
    guard: &mut ProcessGroupGuard,
    reader_handle: thread::JoinHandle<BoundedCapture>,
    cmd_display: &str,
) -> Result<ProofExecutionResult, ArlogError> {
    guard.kill_group_hard();
    let _ = guard.reap_blocking();
    let _ = reader_handle.join();
    Err(flood_error(cmd_display))
}

fn flood_error(cmd_display: &str) -> ArlogError {
    ArlogError::ProofExecutionFailed {
        cmd: cmd_display.to_owned(),
        reason: "proof output exceeded 64 MiB drain ceiling".to_owned(),
    }
}

fn wait_reader_bounded(state: &(Mutex<bool>, Condvar), timeout: Duration) {
    let (lock, cvar) = state;
    let deadline = Instant::now() + timeout;
    let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
    while !*done {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline.saturating_duration_since(now);
        let (guard, wait_res) = cvar
            .wait_timeout(done, rem)
            .unwrap_or_else(|e| e.into_inner());
        done = guard;
        if wait_res.timed_out() {
            break;
        }
    }
}

fn sleep_or_wake_on_reader(state: &(Mutex<bool>, Condvar), duration: Duration) {
    let (lock, cvar) = state;
    let done = lock.lock().unwrap_or_else(|e| e.into_inner());
    if *done {
        drop(done);
        thread::sleep(duration);
    } else {
        let _ = cvar.wait_timeout(done, duration);
    }
}

fn join_reader(
    handle: thread::JoinHandle<BoundedCapture>,
    max_output_bytes: usize,
) -> BoundedCapture {
    handle
        .join()
        .unwrap_or_else(|_| BoundedCapture::new(max_output_bytes))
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn rt_med3_process_group_guard_drop_kills_on_unwind() {
        let mut cmd = Command::new("sleep");
        cmd.arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        let child = cmd.spawn().expect("spawn sleep");
        let raw_pid = i32::try_from(child.id()).expect("pid fits i32");

        let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = ProcessGroupGuard::new(child);
            panic!("simulated mid-execution panic");
        }));
        assert!(unwind.is_err());

        let pid = rustix::process::Pid::from_raw(raw_pid).expect("valid pid");
        assert!(
            matches!(
                rustix::process::test_kill_process(pid),
                Err(rustix::io::Errno::SRCH)
            ),
            "child {raw_pid} must be killed and reaped on unwind"
        );
    }
}
