use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::process::CommandExt;

use crate::core::domain::{
    ENV_PROBE_TIMEOUT_SECS, EnvFingerprint, MAX_ENV_PROBE_STDOUT_BYTES, MAX_ENV_TOOLCHAIN_BYTES,
    ProofEnvPolicy, is_bidi_char,
};
use crate::core::ports::EnvironmentProvider;
use crate::error::ArlogError;

const READ_CHUNK_BYTES: usize = 1_024;
const POLL_INTERVAL_MS: u64 = 10;
const TIMEOUT_GRACE_MS: u64 = 150;
const READER_DRAIN_TIMEOUT_MS: u64 = 200;

#[derive(Debug)]
pub struct OsEnvironmentProvider {
    workspace_root: PathBuf,
    probe_timeout_secs: u64,
    proof_env: ProofEnvPolicy,
    cached: Mutex<Option<EnvFingerprint>>,
}

impl OsEnvironmentProvider {
    pub fn new(workspace_root: impl Into<PathBuf>) -> Self {
        Self {
            workspace_root: workspace_root.into(),
            probe_timeout_secs: ENV_PROBE_TIMEOUT_SECS,
            proof_env: ProofEnvPolicy::default(),
            cached: Mutex::new(None),
        }
    }

    pub fn with_timeout_secs(mut self, timeout_secs: u64) -> Self {
        self.probe_timeout_secs = timeout_secs.max(1);
        self
    }

    pub fn with_proof_env(mut self, policy: ProofEnvPolicy) -> Result<Self, ArlogError> {
        policy.validate()?;
        self.proof_env = policy;
        Ok(self)
    }

    pub fn capture_fresh(&self) -> EnvFingerprint {
        let os = std::env::consts::OS.to_owned();
        let arch = std::env::consts::ARCH.to_owned();
        let toolchain = probe_workspace_toolchain(
            &self.workspace_root,
            self.probe_timeout_secs,
            &self.proof_env,
        );
        let mut candidate = EnvFingerprint {
            os: os.clone(),
            arch: arch.clone(),
            toolchain,
        };
        candidate.clamp_toolchain_to_bounds();
        if candidate.validate().is_ok() {
            candidate
        } else {
            EnvFingerprint {
                os,
                arch,
                toolchain: None,
            }
        }
    }
}

impl EnvironmentProvider for OsEnvironmentProvider {
    fn capture_environment(&self) -> Option<EnvFingerprint> {
        if let Some(existing) = self
            .cached
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Some(existing);
        }
        let fresh = self.capture_fresh();
        let mut guard = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(fresh.clone());
        Some(fresh)
    }

    fn capture_environment_fresh(&self) -> Option<EnvFingerprint> {
        let fresh = self.capture_fresh();
        let mut guard = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(fresh.clone());
        Some(fresh)
    }
}

fn is_regular_non_symlink(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file())
}

fn probe_workspace_toolchain(
    workspace_root: &Path,
    timeout_secs: u64,
    proof_env: &ProofEnvPolicy,
) -> Option<String> {
    if is_regular_non_symlink(&workspace_root.join("Cargo.toml")) {
        return probe_command_first_line_with_env(
            workspace_root,
            "rustc",
            &["--version"],
            timeout_secs,
            proof_env,
        )
        .or_else(|| {
            probe_command_first_line_with_env(
                workspace_root,
                "cargo",
                &["--version"],
                timeout_secs,
                proof_env,
            )
        });
    }
    if is_regular_non_symlink(&workspace_root.join("go.mod")) {
        return probe_command_first_line_with_env(
            workspace_root,
            "go",
            &["version"],
            timeout_secs,
            proof_env,
        );
    }
    if is_regular_non_symlink(&workspace_root.join("package.json")) {
        return probe_command_first_line_with_env(
            workspace_root,
            "node",
            &["--version"],
            timeout_secs,
            proof_env,
        );
    }
    if is_regular_non_symlink(&workspace_root.join("pyproject.toml")) {
        return probe_command_first_line_with_env(
            workspace_root,
            "python3",
            &["--version"],
            timeout_secs,
            proof_env,
        );
    }
    None
}

/// Executes a bounded toolchain probe command (strictly outside `.arlog/lock`) and returns
/// its sanitized first non-empty stdout line (`<= 256` B), or `None` on any error/timeout.
/// Uses a bounded channel receive so detached grandchildren holding stdout open can never
/// block past `timeout_secs + grace`.
pub fn probe_command_first_line(
    workspace_root: &Path,
    program: &str,
    args: &[&str],
    timeout_secs: u64,
) -> Option<String> {
    probe_command_first_line_with_env(
        workspace_root,
        program,
        args,
        timeout_secs,
        &ProofEnvPolicy::default(),
    )
}

pub fn probe_command_first_line_with_env(
    workspace_root: &Path,
    program: &str,
    args: &[&str],
    timeout_secs: u64,
    proof_env: &ProofEnvPolicy,
) -> Option<String> {
    if proof_env.validate().is_err() {
        return None;
    }
    let resolved_env = proof_env.resolve_allowed_env(
        std::env::vars_os().filter_map(|(k, v)| k.into_string().ok().map(|key| (key, v))),
        cfg!(windows),
    );
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(workspace_root)
        .env_clear()
        .envs(resolved_env.pairs)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take()?;
    let mut guard = ProbeProcessGuard::new(child);

    let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(1);
    let _reader_handle = thread::Builder::new()
        .name("arlog-env-probe".to_owned())
        .spawn(move || {
            let bytes = read_bounded_stdout(stdout_pipe, MAX_ENV_PROBE_STDOUT_BYTES);
            let _ = tx.send(bytes);
        })
        .ok()?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let poll_interval = Duration::from_millis(POLL_INTERVAL_MS);

    let exit_status = loop {
        match guard.poll_exited_unreaped() {
            Ok(true) => {
                guard.kill_group_hard();
                break guard.reap_blocking();
            }
            Ok(false) => {
                let now = Instant::now();
                if now >= deadline {
                    guard.kill_group_term();
                    let grace = Instant::now() + Duration::from_millis(TIMEOUT_GRACE_MS);
                    while Instant::now() < grace {
                        if matches!(guard.poll_exited_unreaped(), Ok(true)) {
                            break;
                        }
                        thread::sleep(poll_interval);
                    }
                    guard.kill_group_hard();
                    let _ = guard.reap_blocking();
                    return None;
                }
                let rem = deadline.saturating_duration_since(now);
                thread::sleep(rem.min(poll_interval));
            }
            Err(_) => {
                guard.kill_group_hard();
                let _ = guard.reap_blocking();
                return None;
            }
        }
    };

    if !exit_status.is_some_and(|s| s.success()) {
        return None;
    }
    let raw_bytes = rx
        .recv_timeout(Duration::from_millis(READER_DRAIN_TIMEOUT_MS))
        .ok()?;
    let text = String::from_utf8_lossy(&raw_bytes);
    sanitize_toolchain_line(&text)
}

/// Returns the first line that is non-empty *after* stripping ANSI CSI/OSC/DCS/C1 escape
/// sequences, control characters, BiDi overrides, and UTF-8 BOM (`\u{FEFF}`), collapsing
/// whitespace to single ASCII spaces, and clamping safely on a UTF-8 boundary to `<= 256` B.
pub fn sanitize_toolchain_line(raw: &str) -> Option<String> {
    for line in raw.lines() {
        let cleaned = sanitize_single_toolchain_line(line);
        if !cleaned.is_empty() {
            return Some(cleaned);
        }
    }
    None
}

fn sanitize_single_toolchain_line(line: &str) -> String {
    let bytes = line.as_bytes();
    let mut clean = String::with_capacity(line.len().min(MAX_ENV_TOOLCHAIN_BYTES));
    let mut idx = 0usize;
    let mut prev_space = false;

    while let Some(&b) = bytes.get(idx) {
        if b == 0x1B {
            idx = consume_escape_seq(bytes, idx);
            continue;
        }
        let Some(rest) = line.get(idx..) else {
            break;
        };
        let Some(ch) = rest.chars().next() else {
            break;
        };
        idx = idx.saturating_add(ch.len_utf8());

        if ch == '\u{009B}' {
            idx = consume_csi_body(bytes, idx);
            continue;
        }
        if matches!(
            ch,
            '\u{009D}' | '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}'
        ) {
            idx = consume_osc_body(bytes, idx);
            continue;
        }
        if ch.is_whitespace() {
            if !clean.is_empty() && !prev_space {
                if clean.len().saturating_add(1) > MAX_ENV_TOOLCHAIN_BYTES {
                    break;
                }
                clean.push(' ');
                prev_space = true;
            }
            continue;
        }
        if ch.is_control() || is_bidi_char(ch) || ch == '\u{FEFF}' {
            continue;
        }
        prev_space = false;
        if clean.len().saturating_add(ch.len_utf8()) > MAX_ENV_TOOLCHAIN_BYTES {
            break;
        }
        clean.push(ch);
    }

    clean.trim().to_owned()
}

fn consume_csi_body(bytes: &[u8], mut idx: usize) -> usize {
    while let Some(&b) = bytes.get(idx) {
        if (0x30..=0x3F).contains(&b) {
            idx = idx.saturating_add(1);
        } else {
            break;
        }
    }
    while let Some(&b) = bytes.get(idx) {
        if (0x20..=0x2F).contains(&b) {
            idx = idx.saturating_add(1);
        } else {
            break;
        }
    }
    if let Some(&b) = bytes.get(idx)
        && (0x40..=0x7E).contains(&b)
    {
        idx = idx.saturating_add(1);
    }
    idx
}

fn consume_osc_body(bytes: &[u8], mut idx: usize) -> usize {
    while let Some(&b) = bytes.get(idx) {
        if b == 0x07 {
            return idx.saturating_add(1);
        }
        if b == 0x1B && bytes.get(idx.saturating_add(1)) == Some(&b'\\') {
            return idx.saturating_add(2);
        }
        if b == 0xC2 && bytes.get(idx.saturating_add(1)) == Some(&0x9C) {
            return idx.saturating_add(2);
        }
        idx = idx.saturating_add(1);
    }
    idx
}

fn consume_escape_seq(bytes: &[u8], esc_idx: usize) -> usize {
    let next = esc_idx.saturating_add(1);
    match bytes.get(next).copied() {
        Some(b'[') => consume_csi_body(bytes, next.saturating_add(1)),
        Some(b']') => consume_osc_body(bytes, next.saturating_add(1)),
        Some(b'P' | b'X' | b'^' | b'_') => consume_osc_body(bytes, next.saturating_add(1)),
        Some(0x30..=0x7E) => next.saturating_add(1),
        _ => next,
    }
}

fn read_bounded_stdout<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; READ_CHUNK_BYTES];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let Some(slice) = chunk.get(..n) else {
                    break;
                };
                let rem = max_bytes.saturating_sub(out.len());
                if rem == 0 {
                    // Drain remaining bytes without storing so child cannot block on SIGPIPE
                    // before exiting cleanly.
                    continue;
                }
                let take = slice.len().min(rem);
                if let Some(head) = slice.get(..take) {
                    out.extend_from_slice(head);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    out
}

struct ProbeProcessGuard {
    child: Child,
    reaped: bool,
    group_killed: bool,
    #[cfg(not(unix))]
    cached_status: Option<ExitStatus>,
}

impl ProbeProcessGuard {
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

impl Drop for ProbeProcessGuard {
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
