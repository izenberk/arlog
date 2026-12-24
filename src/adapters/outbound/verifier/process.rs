use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::core::domain::{
    MAX_WINDOWS_PATH_ENTRIES, ProofEnvPolicy, ProofExecutionResult, ProofSandboxConfig,
    has_unsafe_windows_path_syntax, is_forbidden_shell_wrapper, validate_windows_batch_invocation,
};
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
                #[cfg(windows)]
                {
                    let pid = self.child.id();
                    let _ = Command::new("taskkill")
                        .args(["/F", "/T", "/PID", &pid.to_string()])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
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

/// Normalizes a canonical Windows path for safe `Command::new` / `cmd.exe` dispatch:
/// strips local drive verbatim prefix `\\?\X:\...` -> `X:\...`, and fails closed on
/// remote UNC (`\\?\UNC\...` or `\\server\...`) or non-drive verbatim paths.
pub fn normalize_windows_exec_path(path: &Path, cmd_display: &str) -> Result<PathBuf, ArlogError> {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let lower_rest = rest.to_ascii_lowercase();
        if lower_rest.starts_with("unc\\") {
            return Err(ArlogError::ProofExecutionFailed {
                cmd: cmd_display.to_owned(),
                reason: "remote UNC path is forbidden for Windows proof execution".to_owned(),
            });
        }
        let bytes = rest.as_bytes();
        let is_drive_abs = bytes.len() >= 3
            && bytes.first().is_some_and(u8::is_ascii_alphabetic)
            && bytes.get(1) == Some(&b':')
            && matches!(bytes.get(2), Some(b'\\') | Some(b'/'));
        if !is_drive_abs {
            return Err(ArlogError::ProofExecutionFailed {
                cmd: cmd_display.to_owned(),
                reason: "unsupported Windows verbatim device path for proof execution".to_owned(),
            });
        }
        return Ok(PathBuf::from(rest));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(ArlogError::ProofExecutionFailed {
            cmd: cmd_display.to_owned(),
            reason: "remote UNC path is forbidden for Windows proof execution".to_owned(),
        });
    }
    Ok(path.to_path_buf())
}

/// Resolves a bare Windows proof program across `path_dirs` (`.exe` -> `.cmd` -> `.bat`),
/// skipping empty/relative entries and any directory or symlink target inside `workspace_root`
/// to prevent CWD/workspace binary planting. Bounded to `MAX_WINDOWS_PATH_ENTRIES`.
pub fn resolve_windows_program_in_paths(
    program: &str,
    path_dirs: &[PathBuf],
    workspace_root: &Path,
    cmd_display: &str,
) -> Result<PathBuf, ArlogError> {
    if has_unsafe_windows_path_syntax(program) {
        return Err(ArlogError::ProofExecutionFailed {
            cmd: cmd_display.to_owned(),
            reason: "unsafe Windows program path syntax (trailing dot, ADS colon, drive-relative, or UNC prefix)".to_owned(),
        });
    }
    if program.contains('/') || program.contains('\\') || program.contains(':') {
        return normalize_windows_exec_path(Path::new(program), cmd_display);
    }

    let canonical_ws =
        fs::canonicalize(workspace_root).unwrap_or_else(|_| workspace_root.to_path_buf());

    let candidates: Vec<String> = if Path::new(program).extension().is_some() {
        vec![program.to_owned()]
    } else {
        vec![
            format!("{program}.exe"),
            format!("{program}.cmd"),
            format!("{program}.bat"),
        ]
    };

    for dir in path_dirs.iter().take(MAX_WINDOWS_PATH_ENTRIES) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        let Ok(canon_dir) = fs::canonicalize(dir) else {
            continue;
        };
        if canon_dir.starts_with(&canonical_ws) {
            continue;
        }

        for cand_name in &candidates {
            if is_forbidden_shell_wrapper(cand_name) {
                continue;
            }
            let candidate_path = canon_dir.join(cand_name);
            let Ok(meta) = fs::metadata(&candidate_path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let Ok(canon_file) = fs::canonicalize(&candidate_path) else {
                continue;
            };
            if canon_file.starts_with(&canonical_ws) {
                continue;
            }
            if let Some(file_name) = canon_file.file_name().and_then(|n| n.to_str())
                && is_forbidden_shell_wrapper(file_name)
            {
                continue;
            }
            let normalized = normalize_windows_exec_path(&canon_file, cmd_display)?;
            return Ok(normalized);
        }
    }

    Err(ArlogError::ProofExecutionFailed {
        cmd: cmd_display.to_owned(),
        reason: "program not found on PATH (searched .exe, .cmd, .bat outside workspace)"
            .to_owned(),
    })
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

    let resolved_env = spec.proof_env.resolve_allowed_env_for_proof(
        std::env::vars_os().filter_map(|(k, v)| k.into_string().ok().map(|key| (key, v))),
        cfg!(windows),
    );
    let env_scrubbed = Some(resolved_env.env_scrubbed);
    let env_passed_keys = resolved_env.passed_keys;

    let (resolved_sandbox_program, resolved_direct_program): (Option<PathBuf>, Option<PathBuf>) =
        if let Some(sandbox) = spec.proof_sandbox {
            let mut combined_args: Vec<&str> = Vec::with_capacity(
                sandbox
                    .args
                    .len()
                    .saturating_add(1)
                    .saturating_add(spec.args.len()),
            );
            for arg in &sandbox.args {
                combined_args.push(arg.as_str());
            }
            combined_args.push(spec.program);
            combined_args.extend_from_slice(spec.args);

            let resolved_sb = {
                #[cfg(windows)]
                {
                    let path_val = resolved_env
                        .pairs
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
                        .map(|(_, v)| v.clone())
                        .or_else(|| std::env::var_os("PATH"));
                    let path_dirs: Vec<PathBuf> = path_val
                        .as_deref()
                        .map(|raw| std::env::split_paths(raw).collect())
                        .unwrap_or_default();
                    let resolved_sb = resolve_windows_program_in_paths(
                        &sandbox.program,
                        &path_dirs,
                        spec.workspace_root,
                        spec.cmd_display,
                    )?;
                    let resolved_sb_str = resolved_sb.to_string_lossy();
                    validate_windows_batch_invocation(
                        &resolved_sb_str,
                        &combined_args,
                        spec.cmd_display,
                    )?;
                    Some(resolved_sb)
                }
                #[cfg(not(windows))]
                {
                    validate_windows_batch_invocation(
                        &sandbox.program,
                        &combined_args,
                        spec.cmd_display,
                    )?;
                    None
                }
            };
            validate_windows_batch_invocation(spec.program, spec.args, spec.cmd_display)?;
            (resolved_sb, None)
        } else {
            let resolved_direct = {
                #[cfg(windows)]
                {
                    let path_val = resolved_env
                        .pairs
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
                        .map(|(_, v)| v.clone())
                        .or_else(|| std::env::var_os("PATH"));
                    let path_dirs: Vec<PathBuf> = path_val
                        .as_deref()
                        .map(|raw| std::env::split_paths(raw).collect())
                        .unwrap_or_default();
                    let resolved = resolve_windows_program_in_paths(
                        spec.program,
                        &path_dirs,
                        spec.workspace_root,
                        spec.cmd_display,
                    )?;
                    let resolved_str = resolved.to_string_lossy();
                    validate_windows_batch_invocation(&resolved_str, spec.args, spec.cmd_display)?;
                    Some(resolved)
                }
                #[cfg(not(windows))]
                {
                    validate_windows_batch_invocation(spec.program, spec.args, spec.cmd_display)?;
                    None
                }
            };
            (None, resolved_direct)
        };

    // Scope `Command` so parent write pipe handles drop immediately after `spawn()`.
    let child = {
        let mut cmd = if let Some(sandbox) = spec.proof_sandbox {
            let mut c = match resolved_sandbox_program.as_deref() {
                Some(sb_path) => Command::new(sb_path),
                None => Command::new(&sandbox.program),
            };
            c.args(&sandbox.args).arg(spec.program).args(spec.args);
            c
        } else if let Some(resolved_prog) = resolved_direct_program.as_deref() {
            let mut c = Command::new(resolved_prog);
            c.args(spec.args);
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
    let capture_slot = Arc::new(Mutex::new(Some(BoundedCapture::new(spec.max_output_bytes))));

    let reader_flood = Arc::clone(&flood_flag);
    let reader_notify = Arc::clone(&reader_state);
    let reader_capture = Arc::clone(&capture_slot);
    let reader_handle = thread::Builder::new()
        .name("arlog-proof-reader".to_owned())
        .spawn(move || {
            let _notify = NotifyOnDrop {
                state: reader_notify,
            };
            let mut buf = Zeroizing::new([0u8; CAPTURE_READ_CHUNK_BYTES]);
            loop {
                match pipe_reader.read(&mut *buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Some(chunk) = buf.get(..n) {
                            let mut guard =
                                reader_capture.lock().unwrap_or_else(|e| e.into_inner());
                            let Some(capture) = guard.as_mut() else {
                                break;
                            };
                            if !capture.push_chunk(chunk) {
                                reader_flood.store(true, Ordering::Release);
                                break;
                            }
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        })
        .map_err(|source| ArlogError::Io {
            context: "spawn proof output reader thread",
            source,
        })?;

    let deadline = Instant::now() + Duration::from_secs(spec.effective_timeout_secs);
    let poll_interval = Duration::from_millis(POLL_INTERVAL_MS);

    loop {
        if flood_flag.load(Ordering::Acquire) {
            return abort_on_flood(&mut guard, &reader_state, reader_handle, spec.cmd_display);
        }

        match guard.poll_exited_unreaped() {
            Ok(true) => {
                wait_reader_bounded(&reader_state, Duration::from_millis(POST_EXIT_DRAIN_MS));
                // Leader is still an unreaped zombie on Unix, so PGID is kernel-pinned.
                guard.kill_group_hard();
                let status = guard.reap_blocking();
                let capture = collect_reader_capture(
                    &reader_state,
                    reader_handle,
                    &capture_slot,
                    spec.max_output_bytes,
                );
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
                        &reader_state,
                        reader_handle,
                        &capture_slot,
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
                let _ = collect_reader_capture(
                    &reader_state,
                    reader_handle,
                    &capture_slot,
                    spec.max_output_bytes,
                );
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
    reader_state: &(Mutex<bool>, Condvar),
    reader_handle: thread::JoinHandle<()>,
    capture_slot: &Mutex<Option<BoundedCapture>>,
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
            return abort_on_flood(guard, reader_state, reader_handle, cmd_display);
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
    let capture =
        collect_reader_capture(reader_state, reader_handle, capture_slot, max_output_bytes);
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
    reader_state: &(Mutex<bool>, Condvar),
    reader_handle: thread::JoinHandle<()>,
    cmd_display: &str,
) -> Result<ProofExecutionResult, ArlogError> {
    guard.kill_group_hard();
    let _ = guard.reap_blocking();
    #[cfg(unix)]
    {
        let _ = reader_state;
        let _ = reader_handle.join();
    }
    #[cfg(not(unix))]
    {
        wait_reader_bounded(reader_state, Duration::from_millis(POST_EXIT_DRAIN_MS));
        if is_reader_done(reader_state) {
            let _ = reader_handle.join();
        }
    }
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

#[cfg(not(unix))]
fn is_reader_done(state: &(Mutex<bool>, Condvar)) -> bool {
    let (lock, _) = state;
    *lock.lock().unwrap_or_else(|e| e.into_inner())
}

fn collect_reader_capture(
    reader_state: &(Mutex<bool>, Condvar),
    reader_handle: thread::JoinHandle<()>,
    capture_slot: &Mutex<Option<BoundedCapture>>,
    max_output_bytes: usize,
) -> BoundedCapture {
    #[cfg(unix)]
    {
        let _ = reader_state;
        let _ = reader_handle.join();
    }
    #[cfg(not(unix))]
    {
        // Give the pipe a brief bounded drain window after process termination, then detach
        // if an orphaned grandchild on Windows still holds an inherited write handle open.
        wait_reader_bounded(reader_state, Duration::from_millis(POST_EXIT_DRAIN_MS));
        if is_reader_done(reader_state) {
            let _ = reader_handle.join();
        }
    }
    capture_slot
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or_else(|| BoundedCapture::new(max_output_bytes))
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
