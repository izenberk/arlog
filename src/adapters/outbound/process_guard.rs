use std::io;
#[cfg(any(windows, test))]
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

#[cfg(windows)]
use std::fs;
#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(windows)]
use std::process::Stdio;

/// Isolates the spawned child into its own OS process group on Unix (`setpgid(0, 0)`),
/// so group signals (`SIGTERM`/`SIGKILL`) reach all descendants without affecting `arlog`.
pub(crate) fn configure_isolated_process_group(cmd: &mut Command) {
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    #[cfg(not(unix))]
    {
        let _ = cmd;
    }
}

/// Resolves `%SystemRoot%\System32\taskkill.exe` (or `%WINDIR%\System32\taskkill.exe`)
/// strictly from an absolute Windows drive-rooted path, rejecting empty, relative, UNC,
/// traversal (`..`), or NUL-containing values so fallback kills never resolve a planted
/// `taskkill.exe` from CWD or `PATH`.
#[cfg(any(windows, test))]
pub(crate) fn resolve_windows_taskkill_path(
    system_root: Option<&str>,
    windir: Option<&str>,
) -> Option<PathBuf> {
    let raw = system_root
        .filter(|s| !s.trim().is_empty())
        .or_else(|| windir.filter(|s| !s.trim().is_empty()))?
        .trim();

    if raw.contains('\0') || raw.starts_with(r"\\") || raw.starts_with("//") {
        return None;
    }
    let bytes = raw.as_bytes();
    let is_drive_abs = bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/');
    if !is_drive_abs {
        return None;
    }
    if raw.split(['\\', '/']).any(|seg| seg == "..") {
        return None;
    }
    let trimmed = raw.trim_end_matches(['\\', '/']);
    Some(PathBuf::from(format!(r"{trimmed}\System32\taskkill.exe")))
}

/// RAII process-group / Windows Job Object guard guaranteeing deterministic child-tree
/// termination and leader reaping on timeout, output flood, early return, or panic unwind.
pub(crate) struct ManagedProcessGuard<'a> {
    child: Child,
    stop_flag: Option<&'a AtomicBool>,
    reaped: bool,
    group_killed: bool,
    #[cfg(not(unix))]
    cached_status: Option<ExitStatus>,
    #[cfg(windows)]
    job: Option<win32job::Job>,
}

impl<'a> ManagedProcessGuard<'a> {
    pub(crate) fn new(child: Child) -> Self {
        Self::build(child, None)
    }

    pub(crate) fn with_stop_flag(child: Child, stop_flag: &'a AtomicBool) -> Self {
        Self::build(child, Some(stop_flag))
    }

    fn build(child: Child, stop_flag: Option<&'a AtomicBool>) -> Self {
        #[cfg(windows)]
        let job = attach_windows_job(&child);
        Self {
            child,
            stop_flag,
            reaped: false,
            group_killed: false,
            #[cfg(not(unix))]
            cached_status: None,
            #[cfg(windows)]
            job,
        }
    }

    #[allow(dead_code)]
    pub(crate) fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Polls whether the child has exited WITHOUT reaping it on Unix (`WNOWAIT`),
    /// keeping the zombie leader in the process table so its PID/PGID cannot be
    /// reused by the OS before `kill_group_hard()` finishes.
    pub(crate) fn poll_exited_unreaped(&mut self) -> io::Result<bool> {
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

    pub(crate) fn reap_blocking(&mut self) -> Option<ExitStatus> {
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

    pub(crate) fn kill_group_term(&self) {
        if self.reaped {
            return;
        }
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

    pub(crate) fn kill_group_hard(&mut self) {
        if let Some(stop) = self.stop_flag {
            stop.store(true, Ordering::Release);
        }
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
        #[cfg(windows)]
        {
            if let Some(job) = self.job.take() {
                // Dropping a job configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
                // atomically terminates the entire child process tree in the kernel.
                drop(job);
            } else if !self.reaped {
                // Best-effort fallback for nested/restricted Windows environments
                // where job assignment was denied. Strictly pin to `%SystemRoot%\System32\taskkill.exe`
                // to prevent CWD/PATH binary shadowing.
                let sys_root = std::env::var("SystemRoot").ok();
                let windir = std::env::var("WINDIR").ok();
                if let Some(taskkill) =
                    resolve_windows_taskkill_path(sys_root.as_deref(), windir.as_deref())
                    && fs::symlink_metadata(&taskkill)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
                {
                    let pid = self.child.id();
                    let _ = Command::new(&taskkill)
                        .args(["/F", "/T", "/PID", &pid.to_string()])
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status();
                }
            }
            if !self.reaped {
                let _ = self.child.kill();
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            if !self.reaped {
                let _ = self.child.kill();
            }
        }
        self.group_killed = true;
    }
}

impl Drop for ManagedProcessGuard<'_> {
    fn drop(&mut self) {
        if let Some(stop) = self.stop_flag {
            stop.store(true, Ordering::Release);
        }
        if !self.group_killed {
            self.kill_group_hard();
        }
        if !self.reaped {
            let _ = self.child.wait();
            self.reaped = true;
        }
    }
}

#[cfg(windows)]
fn attach_windows_job(child: &Child) -> Option<win32job::Job> {
    let mut info = win32job::ExtendedLimitInfo::new();
    info.limit_kill_on_job_close();
    let job = win32job::Job::create_with_limit_info(&info).ok()?;
    let raw_handle = child.as_raw_handle() as isize;
    job.assign_process(raw_handle).ok()?;
    Some(job)
}

#[cfg(test)]
mod common_tests {
    use super::*;

    #[test]
    fn rt_high1_windows_taskkill_resolver_pins_system32_and_rejects_hostile_roots() {
        assert_eq!(
            resolve_windows_taskkill_path(Some(r"C:\Windows"), None),
            Some(PathBuf::from(r"C:\Windows\System32\taskkill.exe"))
        );
        assert_eq!(
            resolve_windows_taskkill_path(Some(r"C:\Windows\"), None),
            Some(PathBuf::from(r"C:\Windows\System32\taskkill.exe"))
        );
        assert_eq!(
            resolve_windows_taskkill_path(None, Some(r"D:\WINNT")),
            Some(PathBuf::from(r"D:\WINNT\System32\taskkill.exe"))
        );
        // Reject missing, empty, relative, UNC, traversal, or NUL roots (never bare "taskkill").
        assert_eq!(resolve_windows_taskkill_path(None, None), None);
        assert_eq!(resolve_windows_taskkill_path(Some(""), Some("   ")), None);
        assert_eq!(resolve_windows_taskkill_path(Some("Windows"), None), None);
        assert_eq!(
            resolve_windows_taskkill_path(Some(r".\Windows"), None),
            None
        );
        assert_eq!(
            resolve_windows_taskkill_path(Some(r"\\attacker\share"), None),
            None
        );
        assert_eq!(
            resolve_windows_taskkill_path(Some(r"C:\Windows\..\Evil"), None),
            None
        );
        assert_eq!(
            resolve_windows_taskkill_path(Some("C:\\Windows\0evil"), None),
            None
        );
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::Read;
    use std::process::Stdio;
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn o3_managed_process_guard_normal_exit_and_stop_flag_and_unwind_cleanup() {
        // 1. Normal exit returns status cleanly; post-reap kill_group_term/hard are safe no-ops.
        let mut cmd = Command::new("true");
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_isolated_process_group(&mut cmd);
        let child = cmd.spawn().expect("spawn true");
        let mut guard = ManagedProcessGuard::new(child);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if guard.poll_exited_unreaped().expect("poll") {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let status = guard.reap_blocking().expect("reap status");
        assert!(status.success());
        guard.kill_group_term();
        guard.kill_group_hard();
        assert!(guard.reap_blocking().is_none());

        // 2. with_stop_flag sets AtomicBool on kill_group_hard and kills orphaned grandchild tree.
        // `sh` spawns a 60s grandchild holding stdout open and exits immediately; only killing
        // the pinned process group closes the grandchild's pipe FD before the 60s sleep finishes.
        let stop = AtomicBool::new(false);
        let mut cmd = Command::new("sh");
        cmd.args(["-c", "sleep 60 & echo ready; exit 0"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        configure_isolated_process_group(&mut cmd);
        let mut child = cmd.spawn().expect("spawn sh tree");
        let mut stdout = child.stdout.take().expect("stdout");
        let leader_pid = i32::try_from(child.id()).expect("leader pid");

        // Wait until `sh` has spawned the grandchild and printed "ready".
        let mut ready_buf = [0u8; 6];
        stdout.read_exact(&mut ready_buf).expect("read ready");
        assert_eq!(&ready_buf, b"ready\n");

        let leader_rpid = rustix::process::Pid::from_raw(leader_pid).expect("leader pid");
        {
            let mut guard = ManagedProcessGuard::with_stop_flag(child, &stop);
            // Wait for leader `sh` to exit unreaped (WNOWAIT keeps PGID pinned).
            let poll_deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < poll_deadline {
                if guard.poll_exited_unreaped().expect("poll leader") {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert!(!stop.load(Ordering::Acquire));
            guard.kill_group_hard();
            assert!(stop.load(Ordering::Acquire));
            let _ = guard.reap_blocking();
        }

        // Leader must be dead & reaped, and grandchild's stdout pipe must hit EOF immediately.
        assert!(matches!(
            rustix::process::test_kill_process(leader_rpid),
            Err(rustix::io::Errno::SRCH)
        ));
        let eof_started = Instant::now();
        let mut tail = Vec::new();
        stdout.read_to_end(&mut tail).expect("drain stdout to EOF");
        assert!(
            eof_started.elapsed() < Duration::from_secs(2),
            "orphaned grandchild must be killed by PGID SIGKILL, closing stdout pipe immediately"
        );

        // 3. Panic unwind triggers Drop, sets stop_flag, kills and reaps child.
        let unwind_stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop_clone = std::sync::Arc::clone(&unwind_stop);
        let mut cmd2 = Command::new("sleep");
        cmd2.arg("60")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        configure_isolated_process_group(&mut cmd2);
        let child2 = cmd2.spawn().expect("spawn sleep");
        let raw_pid2 = i32::try_from(child2.id()).expect("pid2");

        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = ManagedProcessGuard::with_stop_flag(child2, &stop_clone);
            panic!("simulated panic during subprocess wait");
        }));
        assert!(res.is_err());
        assert!(unwind_stop.load(Ordering::Acquire));
        let pid2 = rustix::process::Pid::from_raw(raw_pid2).expect("pid2");
        assert!(matches!(
            rustix::process::test_kill_process(pid2),
            Err(rustix::io::Errno::SRCH)
        ));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn o3_windows_managed_process_guard_normal_exit_and_unwind_cleanup() {
        // 1. Normal exit returns status cleanly.
        let mut cmd = Command::new("cmd.exe");
        cmd.args(["/C", "exit", "0"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd.spawn().expect("spawn cmd exit 0");
        let mut guard = ManagedProcessGuard::new(child);
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if guard.poll_exited_unreaped().expect("poll") {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let status = guard.reap_blocking().expect("reap status");
        assert!(status.success());

        // 2. Panic unwind triggers Drop, sets stop_flag, and terminates/reaps child cleanly.
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let stop_clone = std::sync::Arc::clone(&stop);
        let mut cmd2 = Command::new("cmd.exe");
        cmd2.args(["/C", "ping", "-n", "30", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child2 = cmd2.spawn().expect("spawn long cmd");
        let started = Instant::now();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _guard = ManagedProcessGuard::with_stop_flag(child2, &stop_clone);
            panic!("simulated panic during Windows subprocess");
        }));
        assert!(res.is_err());
        assert!(stop.load(Ordering::Acquire));
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "Windows job/guard teardown must kill long-running child promptly"
        );
    }
}
