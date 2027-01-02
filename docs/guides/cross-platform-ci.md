# Cross-Platform CI & OS Engineering Notes

Reference notes from verifying `arlog`'s GitHub Actions matrix (`ubuntu-24.04`, `windows-latest`, `macos-15`, MSRV `1.88.0`, and `rustfmt`) across all unit and integration suites. Keep these invariants in mind when adding tests or OS adapters in `v2.5.0+`.

---

## 1. Windows (`windows-latest`)

### Git `core.autocrlf=true` & Embedded Asset Byte Budgets
- **GitHub runner behavior:** `actions/checkout@v6` on `windows-latest` uses `core.autocrlf=true`, converting `\n` to `\r\n` on checkout unless overridden. Files embedded via `include_str!` or measured via `fs::read` grow by +1 byte per line (e.g., `skills/arlog-ops/SKILL.md` grew +69 B from 5,474 B to 5,543 B, exceeding the 5,500 B slim cap).
- **Invariant:** Keep `.gitattributes` enforcing `skills/** text eol=lf` and maintain enough headroom in `skills/arlog-ops/SKILL.md` so byte-budget tests remain deterministic across OSes.

### Mandatory File Locks (`fs4` / `LockFileEx`) & Git Untracked Scanning
- **OS behavior:** Unlike POSIX `flock()` (advisory), Windows `LockFileEx` exclusive locks are **mandatory** — even the same process cannot open and read `.arlog/lock` while holding the exclusive lock.
- **Impact:** Inside a Git repository whose `.gitignore` does not ignore `.arlog/`, calling `git status --untracked-files=all` inside `with_write_tx` returned `.arlog/lock`, causing workspace state hashing to fail with `ERROR_LOCK_VIOLATION`.
- **Invariant:** `capture_live_workspace_audit` in `src/adapters/outbound/git/mod.rs` always excludes untracked workspace `.arlog/` entries and `.arlog/lock` relative to `git_toplevel`.

### Environment Variable Casing (`Path` vs `PATH`) & Windows Safe Baseline
- **OS behavior:** Windows typically defines `Path` (mixed case) plus system roots (`USERPROFILE`, `SYSTEMROOT`, `PATHEXT`, `APPDATA`, `LOCALAPPDATA`, `SystemDrive`). `ProofEnvPolicy::resolve_allowed_env` matches case-insensitively on Windows while preserving the host's original key casing.
- **Invariant:** Cross-platform tests asserting forwarded env keys must match `PATH` case-insensitively under `cfg!(windows)` and include `WINDOWS_SAFE_ENV_BASELINE` alongside `SAFE_ENV_ALLOWLIST`.

### Path Separators & `fs::canonicalize()` Verbatim Prefix (`\\?\`)
- **OS behavior:** `std::fs::canonicalize()` returns `\\?\C:\...` verbatim paths on Windows and normalizes `/` to `\`. Meanwhile, `resolve_windows_program_in_paths` intentionally strips `\\?\` via `normalize_windows_exec_path` so `cmd.exe` accepts executable paths.
- **Invariant:**
  - Never assert hardcoded `/` path strings against `Path::display()` output on Windows (normalize separators or use `Path::join` / `std::path::MAIN_SEPARATOR`).
  - When comparing against `resolve_windows_program_in_paths`, normalize canonical expected paths with `normalize_windows_exec_path`.
  - When testing `policy_seal` error paths, construct nested directories with `.join(...)` (avoiding mixed `\` and `/`) and compare against canonicalized paths.

### Winsock TCP `RST` vs Clean Half-Close (`Shutdown::Write`)
- **OS behavior:** Unlike Linux (which lets a client read buffered bytes before surfacing `ECONNRESET`), Windows Winsock immediately **discards the unread receive buffer** if a peer closes a socket with unread incoming bytes or receives a write after `closesocket`, returning `WSAECONNRESET` with 0 bytes read.
- **Invariant:**
  - `relay/http.rs::write_raw_response` calls `stream.shutdown(Shutdown::Write)` to send a clean TCP FIN before dropping the socket.
  - Slow-drip / early-rejection HTTP tests must read responses concurrently (e.g., on a cloned socket thread) rather than blindly writing after the server timeout closes the connection.

### Inherited Pipe Handles & Process-Tree Termination Without `unsafe`
- **OS behavior:** Under `#![forbid(unsafe_code)]`, `arlog` uses POSIX process groups on Unix (`process_group(0)` + `kill_process_group`), while Windows `Child::kill()` terminates only the direct child. Grandchildren that inherit stdout/stderr pipe handles keep the pipe open until they exit (causing hangs in `reader_handle.join()`).
- **Invariant:**
  - `ManagedProcessGuard` (`src/adapters/outbound/process_guard.rs`) assigns spawned children on `#[cfg(windows)]` to a Windows Job Object (`win32job` with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) for kernel-enforced process-tree termination on timeout/flood/drop, automatically falling back to System32-pinned `%SystemRoot%\System32\taskkill.exe /F /T /PID <pid>` on nested-job-restricted hosts.
  - Output capture is shared via `Arc<Mutex<Option<BoundedCapture>>>` so `#[cfg(not(unix))]` waits the bounded `POST_EXIT_DRAIN_MS` (200 ms) window and extracts captured output without blocking indefinitely if an orphaned grandchild holds the pipe open.

### Slow Disk Lock Contention on Windows CI
- **Runner behavior:** Shared `windows-latest` runners have higher NTFS/atomic-rename latency under concurrent multi-threaded lock contention, which can starve aggressive backoff loops or exceed tight 5s torture-test timeouts.
- **Invariant:** Keep `.arlog/lock` retry backoff smooth (`src/adapters/outbound/filestore/lock.rs`) and give heavy concurrency torture tests generous lock timeouts on Windows (`tests/filestore_wal_recovery.rs`).

### Platform-Specific CLI Validation & `#[cfg]` Hygiene
- **Invariant:** Validate user-supplied CLI inputs (such as `arlog update --version <TAG>`) *before* host-platform support checks (`detect_release_target`), so usage errors (`EXIT_USAGE = 2`) behave consistently on unsupported hosts. Gate Unix-only test imports/helpers with `#[cfg(unix)]` so Windows `clippy -D warnings` stays clean.

---

## 2. Linux (`ubuntu-24.04`)

### Multi-Threaded `ETXTBSY` When Spawning Newly Written Test Scripts
- **OS behavior:** In a multi-threaded Rust test binary, if Thread A writes an executable script via `fs::write` while Thread B calls `fork()` to spawn a child process, the child inherits Thread A's writable FD briefly; when Thread A then runs `execve` on that script, Linux can return `ETXTBSY` (`Text file busy`).
- **Invariant:** In tests that create temporary executable shell scripts alongside concurrent subprocesses (`tests/git_state_binding.rs`, `tests/v2_git_ref_sync.rs`), write the script from an isolated child `/bin/sh` process rather than directly in the multi-threaded test process.

---

## 3. macOS (`macos-15`)

### `/usr/bin/python3` `xcrun` Shim Startup Latency
- **Runner behavior:** On `macos-15`, `/usr/bin/python3` invokes Apple's `xcrun` shim (~1 s cold startup). A `1s` verifier timeout kills the shim before Python prints diagnostic output or installs `SIGTERM` handlers.
- **Invariant:** Give `/usr/bin/python3` timeout tests at least `3s` of startup headroom (`tests/verifier_sandbox.rs`).

### Darwin XNU `SIGKILL` vs `exit(1)` Race in Self-Signaling Tests
- **OS behavior:** On macOS (XNU), `kill -KILL $$` inside a shell helper can race with the subsequent statement if the shell does not block while the signal is delivered, causing the process to exit with status `1` instead of dying by signal.
- **Invariant:** Follow self-signaling commands with a blocking pause (`sleep 5`) in test helpers (`tests/verifier_sandbox.rs`) so the signal is guaranteed to terminate the process before fallback exit code executes.

### Platform-Specific Clippy Lints & Runner Capacity
- **Clippy:** Helper functions with `#[cfg(target_os = "linux")]` branches (e.g., `/proc/<pid>/status`) collapse to simpler expressions on macOS and can trigger `clippy::needless_bool` under `-D warnings`. Keep the non-Linux fallback expression direct.
- **Release runner capacity:** Hosted `macos-15` runners occasionally experience capacity-related queue timeouts (`The job was not acquired by Runner of type hosted`). Re-running the failed release job or triggering `workflow_dispatch` with the existing tag resolves transient outages without modifying code.

---

## 4. CI Workflow Diagnostics

- `.github/workflows/ci.yml` runs `cargo test --all-targets --locked --no-fail-fast` so any multi-target failure reports every failing integration binary in a single CI pass rather than stopping at the first target.
