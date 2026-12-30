# Technical Spec 45 — Cross-Platform Portability & Modularity Refactor (`v2.5.0`)

## 1. Metadata & Ownership Mode
- **Target Paths:**
  - `Cargo.toml` (`spec-gated` — explicitly approves adding `"fs"` feature to existing Unix `rustix` and adding Windows-only `win32job = "2"`)
  - `src/adapters/outbound/secure_fs.rs`, `src/adapters/outbound/process_guard.rs` (`agent-delegated`)
  - `src/adapters/outbound/filestore/{io.rs,mod.rs}`, `src/adapters/outbound/policy_seal.rs`, `src/adapters/outbound/sync_remote.rs`, `src/adapters/outbound/relay/{state.rs,watch/}`, `src/adapters/outbound/crypto/keystore/`, `src/adapters/outbound/verifier/process.rs`, `src/adapters/outbound/git/process.rs`, `src/adapters/outbound/env.rs` (`agent-delegated`)
  - `src/adapters/inbound/cli/{workspace.rs,sync.rs,machine.rs,policy.rs,audit.rs,handlers.rs}`, `src/adapters/inbound/mcp/tools.rs` (`agent-delegated`)
  - `src/core/ports/inbound.rs`, `src/core/services/{mod.rs,query.rs,command/,diagnostics/mod.rs,diagnostics/audit/}` (`agent-delegated`)
  - `tests/`, `CHANGELOG.md`, `README.md`, `docs/ROADMAP.md`, `docs/HANDOFF.md`, `skills/arlog-ops/` (`agent-delegated`)
- **Status:** `LOCKED` *(Human full-auto approval granted after Requirements Brief 45 sign-off)*
- **Owner Mode:** `agent-delegated` (`Cargo.toml` `spec-gated`, approved here per `ADR-001` & `ADR-0010`)
- **Linked Requirements Brief:** `docs/briefs/45-v2-5-0-portability-and-modularity-refactor.md`

## 2. Scope & Explicit Non-Goals
- **In Scope:**
  1. Shared Unix secure-file adapter (`secure_fs.rs`) backed by `rustix::fs::OFlags` & `rustix::io::Errno::LOOP`, replacing all 10 hardcoded Unix flag/error sites (adding `O_NONBLOCK` FIFO protection to `relay/state.rs`).
  2. Shared process-group RAII guard (`process_guard.rs`) replacing the 3 duplicated guards (`verifier/process.rs`, `git/process.rs`, `env.rs`) and adding Windows Job Object (`win32job`) child-tree containment with safe fallback to `taskkill /F /T /PID` + `child.kill()` on nested-job failure.
  3. Canonical `AuditContext<'a, V>`, `CommandPorts`, `CommandServiceConfig`, and `ActorContext<'a>` collapsing telescoping audit/command overloads and reconciling `CommandPort`/`QueryPort` with actual driving-adapter operations.
  4. Cohesive sub-module decomposition of `command.rs`, `watch.rs`, `audit.rs`, and `keystore.rs`.
  5. `v2.5.0` release version bump, `CHANGELOG.md`, and docs refresh (preserving embedded size caps).
- **Explicit Non-Goals:** Splitting `cli/args.rs`, `filestore/mod.rs`, or `mcp/tools.rs`; keeping legacy Rust library wrapper shims; editing `docs/BLUEPRINT.md` or `AGENTS.md`; changing CLI flags, exit codes, JSON/YAML/Markdown schemas, MCP tool schemas, BLAKE3 hashes, or `ARLOGBN2` wire formats.

## 3. Public Contracts & Constants

### 3.1 Approved Manifest Changes (`Cargo.toml`)
- `[package] version = "2.5.0"`
- `[target.'cfg(unix)'.dependencies] rustix = { version = "1", features = ["process", "fs"] }`
- `[target.'cfg(windows)'.dependencies] win32job = "2"` (safe Job Object wrapper; zero `unsafe` in `arlog`; zero Unix/macOS binary impact).

### 3.2 Shared Unix Secure-File Adapter (`src/adapters/outbound/secure_fs.rs`)
```rust
pub(crate) enum SecureOpenError {
    NotFound(io::Error),
    Symlink,
    NotRegularFile,
    ConcurrentSwap,
    TooLarge { size_bytes: u64, max_bytes: u64 },
    InsecurePermissions { mode: u32 },
    Io(io::Error),
}

pub(crate) struct SecureOpenOptions {
    pub max_bytes: Option<u64>,
    pub require_owner_only: bool,
}

pub(crate) fn apply_nofollow_flags(opts: &mut OpenOptions, nonblock: bool);
pub(crate) fn is_eloop_error(err: &io::Error) -> bool;
pub(crate) fn open_regular_file_secure(
    path: &Path,
    options: SecureOpenOptions,
) -> Result<(File, fs::Metadata), SecureOpenError>;
pub(crate) fn read_regular_file_bounded_secure(
    path: &Path,
    max_bytes: u64,
    require_owner_only: bool,
) -> Result<Vec<u8>, SecureOpenError>;
```
- **Compile-Time Caps (Preserved):** Passphrase/token files `<= 4_096` B, config/metadata/seal `<= 65_536` B, sync remote `<= 131_072` B, relay state `<= 1_048_576` B, state snapshot `<= 16_777_216` B, sync bundle `<= 67_108_864` B. Pre-allocation `Vec::with_capacity` occurs strictly after validating `len <= max_bytes`.

### 3.3 Shared Process-Group & Windows Job-Object Guard (`src/adapters/outbound/process_guard.rs`)
```rust
pub(crate) fn configure_isolated_process_group(cmd: &mut Command);

pub(crate) struct ManagedProcessGuard<'a> { /* Child, Option<&'a AtomicBool>, reaped, group_killed, #[cfg(not(unix))] cached_status, #[cfg(windows)] job: Option<win32job::Job> */ }

impl<'a> ManagedProcessGuard<'a> {
    pub(crate) fn new(child: Child) -> Self;
    pub(crate) fn with_stop_flag(child: Child, stop_flag: &'a AtomicBool) -> Self;
    pub(crate) fn child_mut(&mut self) -> &mut Child;
    pub(crate) fn poll_exited_unreaped(&mut self) -> io::Result<bool>;
    pub(crate) fn reap_blocking(&mut self) -> Option<ExitStatus>;
    pub(crate) fn kill_group_term(&self);
    pub(crate) fn kill_group_hard(&mut self);
}
```
- **Preserved Bounds:** Verifier poll `10` ms, grace `200` ms, post-exit drain `200` ms, fallback exit code `124`; git poll `10` ms, grace `250` ms; toolchain probe timeout `5` s.

### 3.4 Canonical Core APIs & Reconciled Inbound Ports
- **`src/core/domain/event.rs` or `src/core/ports/inbound.rs`:**
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct ActorContext<'a> {
      pub actor: &'a str,
      pub model_id: Option<&'a str>,
  }
  impl<'a> ActorContext<'a> {
      pub const fn new(actor: &'a str) -> Self;
      pub const fn with_model_id(self, model_id: Option<&'a str>) -> Self;
  }
  ```
- **`src/core/services/diagnostics/audit/mod.rs`:**
  ```rust
  pub struct AuditContext<'a, V: SignatureVerifier = NoopSignatureVerifier> {
      pub registry: Option<&'a MachineRegistry>,
      pub sig_verifier: &'a V,
      pub local_env: Option<&'a EnvFingerprint>,
      pub required_suite: Option<&'a RequiredCompletionSuite>,
      pub extra: Option<&'a AuditExtraContext>,
  }
  pub fn build_audit_digest<H: Hasher, V: SignatureVerifier>(
      state: &SessionState,
      events: &[Event],
      hasher: &H,
      ctx: &AuditContext<'_, V>,
      req: &AuditDigestRequest,
  ) -> Result<AuditDigestOutput, ArlogError>;
  ```
  Removes `build_audit_digest_with_{attestation,context,full_context,extra_context}` and the 4 matching `QueryService::get_audit_digest_with_*` overloads.
- **`src/core/services/command/mod.rs`:**
  ```rust
  #[derive(Debug, Clone, Default)]
  pub struct CommandServiceConfig {
      pub require_local_env_proof: bool,
      pub require_git_binding: bool,
      pub allow_cross_task_proof_reuse: bool,
      pub required_completion_suite: Option<RequiredCompletionSuite>,
  }
  pub struct CommandPorts<W, A, E, SV> {
      pub workspace_state: W,
      pub signer: A,
      pub env_provider: E,
      pub sig_verifier: SV,
  }
  ```
  Provides `CommandService::new(...)` and `CommandService::with_ports(..., ports, config)` plus focused builder methods; removes 10-arg `with_v2_ports` and intermediate telescoping constructors (`with_workspace_state`, `with_workspace_state_and_signer`).
- **`src/core/ports/inbound.rs`:**
  - `CommandPort`: `init_workspace`, `set_goal`, `clear_goal`, `append_event(branch, ActorContext, tier, payload)`, `manage_task_claim`, `run_proof(branch, task, program, args, timeout_override_secs)`, `run_proof_suite`, `request_human(branch, ActorContext, req)`, `record_human_decision(branch, ActorContext, dec)`, `fork_branch`, `unhalt_branch`.
  - `QueryPort`: `get_state`, `get_recent_events`, `get_filtered_events_with_tip`, `get_handoff`, `get_task_handoff`, `get_task_context`, `get_event`, `get_event_inspection`, `get_proof_detail`, `get_ledger_stats`, `get_audit_digest<V: SignatureVerifier>`, `verify_chain`, `verify_branch_full<V: SignatureVerifier>`, `verify_attestations<V: SignatureVerifier>`, `replay_at`, `list_branches`.

## 4. Data Layout / Execution Mechanics
- **Unix Secure-File Sequence:** `symlink_metadata(path)` -> reject symlink / non-file / `len > max_bytes` -> `OpenOptions::read(true)` + `apply_nofollow_flags(&mut opts, true)` (`OFlags::NONBLOCK | OFlags::NOFOLLOW`) -> map `is_eloop_error` to `SecureOpenError::Symlink` -> `file.metadata()` -> reject `!is_file()` -> verify `lmeta.dev() == fmeta.dev() && lmeta.ino() == fmeta.ino()` -> if `require_owner_only` reject `(mode & 0o077) != 0` -> re-check `fmeta.len() <= max_bytes` -> bounded `.take(max_bytes + 1)` read. For lock files (`filestore/mod.rs`, `relay/state.rs`), apply `apply_nofollow_flags(&mut opts, true)` with `read(true).write(true).create(true).truncate(false)` and check `is_eloop_error` + `fmeta.is_file()` + `dev`/`ino` continuity before acquiring flock.
- **Process Guard Lifecycle:**
  - *Spawn:* Caller invokes `configure_isolated_process_group(&mut cmd)` before `cmd.spawn()`, then immediately wraps `Child` in `ManagedProcessGuard::new` / `with_stop_flag`.
  - *Windows Job Attachment:* In `new`/`with_stop_flag`, create `win32job::Job`, enable `limit_kill_on_job_close()`, and assign `child`'s process handle. Any error yields `job = None` (safe fallback).
  - *Poll/Kill/Drop:* Unix uses `waitid(WNOWAIT | WNOHANG | WEXITED)` so PID/PGID cannot be recycled before `kill_process_group(KILL)`. Windows uses `try_wait()` caching `ExitStatus` once exited. `kill_group_hard()` sets `stop_flag`, terminates Unix PGID + direct child (or on Windows drops `self.job.take()` -> kernel `KILL_ON_JOB_CLOSE`, else runs `taskkill /F /T /PID` + `child.kill()`). `Drop` guarantees `kill_group_hard()` + `child.wait()` under `panic = "unwind"`.
- **Module Decomposition Map:**
  - `src/core/services/command/{mod.rs,events.rs,proof.rs,completion.rs,validation.rs}`
  - `src/core/services/diagnostics/audit/{mod.rs,rules_integrity.rs,rules_workflow.rs}`
  - `src/adapters/outbound/relay/watch/{mod.rs,wakeup.rs,sync_ops.rs,emit.rs}`
  - `src/adapters/outbound/crypto/keystore/{mod.rs,tokens.rs,crypto_ops.rs,fs_ops.rs}`

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Symlink at any of the 10 secure-file paths (pre-open or race) | `symlink_metadata` + `O_NOFOLLOW` (`Errno::LOOP`) | Fail closed with caller's typed error (`CorruptLedger`/`InvalidInput`/`KeystoreSecurityViolation`/`PolicySeal*`) | `0` bytes read |
| FIFO / socket / device swapped into any of the 10 paths (incl. `relay/state.rs` lock) | `O_NONBLOCK` + `!fmeta.is_file()` | Return immediately without blocking; fail closed | `0` bytes read, `0` hang |
| Concurrent file replacement between `lstat` and `open` | Unix `lmeta.dev() != fmeta.dev() \|\| lmeta.ino() != fmeta.ino()` | Fail closed (`ConcurrentSwap`) | `0` bytes read |
| Over-cap file growth during open/read | Pre-open `lmeta.len()`, post-open `fmeta.len()`, and `.take(max_bytes + 1)` | Fail closed (`TooLarge`) before unbounded allocation | `<= max_bytes + 1` B |
| Group/world-readable (`0o077 != 0`) secret/seal/passphrase file | Post-open `fmeta.permissions().mode() & 0o077 != 0` | Fail closed (`InsecurePermissions`) | `0` bytes read |
| Subprocess spawns runaway grandchild and times out / floods / panics | `ManagedProcessGuard` (`waitid WNOWAIT` + `kill_process_group` on Unix; `win32job` `KILL_ON_JOB_CLOSE` on Windows; `Drop` on unwind) | Terminate entire process tree and reap leader before returning | Bounded by timeout + `250` ms grace |
| Windows host denies nested Job Object assignment | `win32job` error caught during `ManagedProcessGuard::new` | Degrade cleanly (`job = None`) to `taskkill /F /T /PID` + `child.kill()` without panic | `1` fallback kill call |
| Unaligned `CommandPort`/`QueryPort` or `src/core/` OS leak | Rust compiler + hexagonal import audit | Compile-time verification; `src/core/` keeps zero OS/adapter imports | Zero runtime cost |

## 6. Falsifiable Acceptance Oracles
1. **O1 (Zero Hardcoded Unix Flags):** Static repository assertion/grep confirms zero occurrences of hardcoded `custom_flags(0x` or `raw_os_error() == Some(40|62)` across `src/`.
2. **O2 (Portable Secure-File Rejection):** Unit tests for `secure_fs` verify on Unix that (a) symlink -> `SecureOpenError::Symlink`, (b) FIFO -> `SecureOpenError::NotRegularFile` completing in `< 500` ms without hanging, (c) oversized file -> `SecureOpenError::TooLarge`, (d) `0644` file with `require_owner_only: true` -> `SecureOpenError::InsecurePermissions`, and (e) `relay/state.rs` rejects a FIFO or symlink lock file without hanging.
3. **O3 (Unified Process Guard & Grandchild Cleanup):** Unit tests for `process_guard` verify (a) normal child exit returns status without killing, (b) runaway child + grandchild killed on timeout/hard-kill leaves neither alive, (c) `Drop` during `catch_unwind` panic kills and reaps the child group, and (d) `with_stop_flag` sets the `AtomicBool` on `kill_group_hard` and `Drop`.
4. **O4 (Reconciled Ports & Canonical Audit/Command APIs):** Integration test exercises `CommandPort` (`set_goal`, `clear_goal`, `append_event` with `ActorContext`, `manage_task_claim`, `run_proof`, `run_proof_suite`, `request_human`, `record_human_decision`) and `QueryPort` (`get_audit_digest` with `AuditContext`, `verify_branch_full`, `get_proof_detail`, `get_event_inspection`, `get_task_context`, `get_filtered_events_with_tip`, `get_ledger_stats`) strictly through trait bounds.
5. **O5 (Module Decomposition Parity):** All existing unit and integration tests across `command`, `watch`, `audit`, and `keystore` pass identically with zero behavioral drift, zero `#![forbid(unsafe_code)]` violations, and zero `src/core/` adapter/OS imports.
6. **O6 (`v2.5.0` Release & Size Caps):** `Cargo.toml` reports `2.5.0`, `CHANGELOG.md` documents `v2.5.0`, `SKILL.md <= 8_192` B, `references/cli.md <= 16_384` B, MCP `initialize.instructions <= 2_048` B, and full quality gates (`cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets --locked`) pass green via OS-verified `arlog` proofs.
