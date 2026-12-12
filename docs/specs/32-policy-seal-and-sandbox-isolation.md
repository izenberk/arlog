# Slice 32 — Out-of-Workspace Policy Seal & Subprocess/Git-Probe Isolation

## 1. Metadata & Ownership Mode
- **Status:** `LOCKED` *(user-authorized full-auto execution from frozen brief)*
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/32-v2-3-verification-and-trust-hardening.md` (Findings #1, #6)
- **Target Paths:**
  - `src/error.rs`
  - `src/core/domain/bounds.rs`, `src/core/domain/policy.rs`, `src/core/domain/state.rs`, `src/core/domain/mod.rs`
  - `src/core/services/diagnostics/audit.rs`, `src/core/services/diagnostics/mod.rs`, `src/core/services/mod.rs`
  - `src/adapters/outbound/policy_seal.rs`, `src/adapters/outbound/mod.rs`
  - `src/adapters/outbound/git/process.rs`
  - `src/adapters/outbound/verifier/mod.rs`, `src/adapters/outbound/verifier/process.rs`
  - `src/adapters/inbound/cli/args.rs`, `src/adapters/inbound/cli/allowlist.rs`, `src/adapters/inbound/cli/handlers.rs`, `src/adapters/inbound/cli/mod.rs`, `src/adapters/inbound/cli/policy.rs`, `src/adapters/inbound/cli/workspace.rs`
  - `src/adapters/inbound/mcp/protocol.rs`, `src/adapters/inbound/mcp/server.rs`, `src/adapters/inbound/mcp/tools.rs`
  - `tests/v2_3_policy_seal_and_isolation.rs`

## 2. Scope & Explicit Non-Goals
- **In Scope:**
  1. Out-of-workspace plain-text Tier-2 policy seal (`<policy_dir>/<workspace_hash>.json`) storing the BLAKE3 digest of `.arlog/config.json`, auto-sealed on `arlog init` and `arlog allowlist add|remove`, plus Tier-2 CLI `arlog policy seal` and `arlog policy status [--json]`.
  2. Fail-closed seal enforcement in `WorkspaceRuntime`, `arlog mcp` (all Tier-1 mutating/proof tools blocked on mismatch/invalid seal; read-only tools remain available and surface `CONFIG_SEAL_MISMATCH` / `UNSEALED_CONFIG` in `arlog_get_audit_digest`), and `arlog prove` (exit `3`).
  3. Hardened `git` subprocess flags (`-c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.ext.allow=never`) on all `run_git_bounded*` invocations.
  4. Optional Tier-2 external proof sandbox wrapper (`Config.proof_sandbox`) failing closed on spawn error, plus tightened child process-group + direct-child `SIGKILL` cleanup.
- **Explicit Non-Goals:** Built-in Linux Landlock/namespace/seccomp sandboxing; syncing policy seals across machines; new crate dependencies; `unsafe` code.

## 3. Public Contracts & Constants
- **Compile-Time Bounds (`src/core/domain/bounds.rs`):**
  - `MAX_POLICY_SEAL_FILE_BYTES: usize = 16_384`
  - `MAX_PROOF_SANDBOX_ARGS: usize = 16`
  - `MAX_PROOF_SANDBOX_ARG_BYTES: usize = 256`
  - `POLICY_WORKSPACE_HASH_DOMAIN: &[u8] = b"arlog-policy-workspace-v1\0"`
  - `POLICY_DIR_ENV_VAR: &str = "ARLOG_POLICY_DIR"`
- **Domain Types (`src/core/domain/policy.rs` & `state.rs`):**
  - `PolicySealStatus`:
    - `Sealed { config_blake3: String }`
    - `Unsealed`
    - `Mismatch { expected_blake3: String, actual_blake3: String }`
    - `InvalidSeal { reason: String }`
  - `ProofSandboxConfig` (`#[serde(deny_unknown_fields)]`): `{ program: String, #[serde(default)] args: Vec<String> }`, validated via `ProofSandboxConfig::validate(&self) -> Result<(), ArlogError>` (non-empty program `<= 128 B`, forbids shell wrappers, `args.len() <= 16`, each arg `<= 256 B` and free of control chars/NUL).
  - `Config.proof_sandbox: Option<ProofSandboxConfig>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`).
- **Errors (`src/error.rs` & `mcp/protocol.rs`):**
  - `ArlogError::ConfigSealMismatch { reason: String }` -> CLI `EXIT_INTEGRITY` (`3`), MCP `McpToolErrorCode::ConfigSealMismatch` (`"CONFIG_SEAL_MISMATCH"`).
- **Audit Flags (`src/core/services/diagnostics/audit.rs`):**
  - `RiskFlagCode::ConfigSealMismatch` (`RiskSeverity::Critical`)
  - `RiskFlagCode::UnsealedConfig` (`RiskSeverity::Medium`)
  - `AuditExtraContext` struct carrying optional `policy_seal_status: Option<PolicySealStatus>` (extensible in Slices 33–34 without signature churn).
- **Mechanism Trade-Offs Settled:**
  - *Policy dir resolution:* `ARLOG_POLICY_DIR` -> `$XDG_CONFIG_HOME/arlog/policies` -> `$HOME/.config/arlog/policies` -> `%APPDATA%\arlog\policies`. Must resolve outside canonical `workspace_root` and reject symlinks.
  - *Legacy/read-only-HOME init:* If `ARLOG_POLICY_DIR` is explicitly set or an existing seal is present, write failures fail closed; if `arlog init` runs with no `ARLOG_POLICY_DIR` and the default home path is unwritable (e.g., restricted CI sandbox), emit a stderr warning and leave workspace `Unsealed`.
  - *Sandbox wrapper vs. allowlist/cmd_blake3:* Allowlist matching and `cmd_blake3` continue to hash the underlying `(program, args)`; the sandbox wrapper prepends `[sandbox.program, sandbox.args...]` strictly at OS `Command::new` spawn time.

## 4. Data Layout / Execution Mechanics
- **Policy Seal File (`<policy_dir>/<workspace_hash>.json`, `0600` on Unix, atomic rename):**
  - `workspace_hash = blake3(POLICY_WORKSPACE_HASH_DOMAIN || canonical_workspace_root_os_bytes).to_hex()`.
  - JSON (`#[serde(deny_unknown_fields)]`): `{ "format_version": 1, "workspace_root": "<utf8>", "config_blake3": "<64-hex>", "sealed_at_unix_secs": <u64> }`.
- **WorkspaceRuntime Reload & Gate Mechanics:**
  - On `open()` and `reload_config_if_changed()`: read `.arlog/config.json` bounded (`<= MAX_CONFIG_JSON_BYTES`, symlink-rejected), compute `actual_blake3`, and verify against `<policy_dir>/<workspace_hash>.json`.
  - If `Mismatch` or `InvalidSeal` on reload: **do not** swap `command`/allowlist/proof_env/suites to the unverified config; record `policy_seal_status` as `Mismatch`/`InvalidSeal` so all Tier-1 writes/proofs return `ConfigSealMismatch` while read-only tools remain operational and report the `CRITICAL` audit flag.
  - On `open()` with `Mismatch`/`InvalidSeal`: still construct read-only `QueryService` (never executing proofs), record `policy_seal_status`, and fail closed on `ensure_policy_seal_valid()`.
- **Git Probe Hardening:**
  - `run_git_bounded_with_options` prepends `["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never"]` before `args` on every git subprocess spawn.
- **Proof Process Cleanup:**
  - `ProcessGroupGuard::kill_group_hard()` sends `SIGKILL` to the process group AND invokes `self.child.kill()` before reaping.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Agent edits `.arlog/config.json` mid-session (loosens allowlist / drops suite) | `reload_config_if_changed` compares raw BLAKE3 against external seal | Reject all Tier-1 writes/proofs with `CONFIG_SEAL_MISMATCH`; keep old policy; read-only audit flags `CRITICAL` | `<= 64 KiB` read |
| Agent edits `.arlog/config.json` before `arlog mcp` starts | `WorkspaceRuntime::open` checks external seal | Read-only tools stay up with `CONFIG_SEAL_MISMATCH` flag; Tier-1 writes/proofs fail closed | `<= 64 KiB` read |
| `ARLOG_POLICY_DIR` pointed inside workspace or symlinked | Canonical containment + `symlink_metadata` check | Reject fail-closed (`ConfigSealMismatch` / `InvalidInput`) | O(path depth) |
| Corrupt/oversized/symlinked seal file | `symlink_metadata` + `<= 16 KiB` bounded read + strict `deny_unknown_fields` | `PolicySealStatus::InvalidSeal` -> fail closed on writes/proofs; `CRITICAL` audit flag | `<= 16 KiB` read |
| Configured `proof_sandbox` binary missing or spawn fails | `Command::spawn` returns `Err` | Return `ProofExecutionFailed`; never fall back to unsandboxed execution | 0 child procs |
| Hostile `.git/config` `core.fsmonitor` / `core.hooksPath` / `ext::` | Prepended `-c` flags on every git probe | Git ignores repo-defined fsmonitor, hooks, and `ext` protocol | 0 hostile execs |

## 6. Falsifiable Acceptance Oracles
1. **O1 (Init auto-seal & `policy status`):** With `ARLOG_POLICY_DIR` set to a temp dir outside workspace, `arlog init` creates a `0600` seal file; `arlog policy status --json` reports `status: "sealed"` with matching 64-char `config_blake3`.
2. **O2 (Tamper blocks Tier-1 writes/proofs, allows read-only audit):** After sealing, mutating `.arlog/config.json` on disk (both before MCP start and mid-session) causes `arlog_append_event`, `arlog_run_proof`, `arlog_run_proof_suite`, `arlog_request_human`, `arlog_record_decision` to fail with `CONFIG_SEAL_MISMATCH` and `arlog prove` to exit `3`, while `arlog_get_state` and `arlog_get_audit_digest` succeed and emit `RiskFlagCode::ConfigSealMismatch` (`CRITICAL`).
3. **O3 (Tier-2 re-seal & allowlist auto-reseal):** Running `arlog allowlist add` or `arlog policy seal` updates the external seal and restores Tier-1 MCP writes/proofs cleanly.
4. **O4 (Legacy unsealed workspace):** A workspace initialized without a seal file operates normally and emits `RiskFlagCode::UnsealedConfig` (`MEDIUM`) in `arlog_get_audit_digest`.
5. **O5 (Policy dir containment & symlink rejection):** Setting `ARLOG_POLICY_DIR` inside the workspace root or replacing the seal file with a symlink fails closed.
6. **O6 (External `proof_sandbox` wrapper & fail-closed):** Configuring a valid wrapper executable invokes `[wrapper, wrapper_args..., program, args...]` while keeping `cmd_blake3` identical to unwrapped `(program, args)`; configuring a missing wrapper binary fails closed with `ProofExecutionFailed` and never runs the underlying program; `> 16` sandbox args or shell wrapper program fails `Config::validate()`.
7. **O7 (Git-probe hardening):** A repository with a hostile `.git/config` `core.fsmonitor` command does not execute that command during `GitWorkspaceStateProvider::capture_workspace_state`.
