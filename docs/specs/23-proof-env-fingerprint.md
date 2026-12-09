# Technical Specification — Slice 23: Proof Environment Fingerprinting & Cross-Machine Trust-but-Verify

## 1. Metadata & Ownership Mode

- **Slice:** `23-proof-env-fingerprint` (`v2.0` Phase 2/4)
- **Status:** `LOCKED` (approved under user full-auto authorization)
- **Owner Mode:** `agent-delegated`
- **Linked Brief / ADR:** `docs/briefs/22-v2-0-cross-machine-sync.md`, `docs/adr/0008-v2-cross-machine-architecture.md`
- **Target Paths:**
  - Create: `src/adapters/outbound/env.rs`, `tests/v2_proof_env_fingerprint.rs`
  - Modify: `src/core/domain/{bounds,event,state,reducer}.rs`, `src/core/ports/{mod,outbound}.rs`, `src/core/services/{command,query,diagnostics/mod,diagnostics/audit}.rs`, `src/adapters/outbound/{mod,filestore/mod,redactor,projector/{mod,dashboard,handoff,task_handoff,markdown}}.rs`, `src/adapters/inbound/{cli/workspace,mcp/tools}.rs`
  - Read-Only (DO NOT TOUCH): `docs/BLUEPRINT.md`, `AGENTS.md`, `Cargo.toml`

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Bounded additive `EnvFingerprint` (`<= 512 B` serialized JSON: `os`, `arch`, optional `toolchain`) on `EventDetail::Proof`, plus additive `latest_proof_env` / `latest_proof_machine_id` on `TaskRecord` and `env_fingerprint` / `machine_id` on `ProofDetail`.
  2. Pure `EnvironmentProvider` outbound port in `src/core/ports/outbound.rs` (`NoopEnvironmentProvider` default) and bounded `OsEnvironmentProvider` adapter in `src/adapters/outbound/env.rs` (compile-time OS/arch + bounded workspace-manifest toolchain probe).
  3. Opt-in machine-local `Config.require_local_env_proof: bool` (default `false`) in `.arlog/config.json`.
  4. Hardened `COMPLETED` validation in `CommandService`:
     - Always verify `Proof` event hash (`Hasher::verify_event_hash`) and envelope (`validate_envelope`).
     - When workspace is enrolled (`.arlog/machines.json` loaded atomically inside `LedgerWriteTx`) OR proof carries `machine_id`/`attestation`: fail closed unless Ed25519 signature verifies (`AttestationStatus::Verified`) against `.arlog/machines.json` (never accept unattested, forged, untrusted, or revoked proofs in enrolled workspaces).
     - Remote attested proofs (`proof.machine_id != local_machine_id`) require a matching committed Git `HEAD` with a clean working tree (`is_dirty == false`, `head_sha.is_some()`, matching `working_tree_digest` and `untracked_policy`); dirty/non-git/mismatched-HEAD remote proofs fail closed with `ArlogError::StaleProof`.
     - When `Config.require_local_env_proof == true`: reject any proof lacking `env_fingerprint` or whose `env_fingerprint != local_env` with `ArlogError::StaleProof`.
  5. `RiskFlagCode::CrossEnvProofMismatch` (`RiskSeverity::Medium`) in `AuditDigest` (suppressing non-cited mismatches superseded by a strictly newer same-task matching-env OS-verified GREEN proof), plus proof env & mismatch rendering across `dashboard`, `handoff`, `task_handoff`, `markdown`, and `format_event_line`.
- **Non-Goals:** E2EE bundle export/import and auto-fork `SyncPlanner` (`Slice 24`), Git `refs/arlog/*` transport and `v2.0.0` release (`Slice 25`), new Cargo dependencies, new CLI subcommands or MCP tools.

## 3. Public Contracts & Constants

### 3.1 Bounds (`src/core/domain/bounds.rs`)
- Existing: `MAX_ENV_FINGERPRINT_BYTES: usize = 512`
- New:
  - `MAX_ENV_OS_BYTES: usize = 64`
  - `MAX_ENV_ARCH_BYTES: usize = 64`
  - `MAX_ENV_TOOLCHAIN_BYTES: usize = 256`
  - `ENV_PROBE_TIMEOUT_SECS: u64 = 2`
  - `MAX_ENV_PROBE_STDOUT_BYTES: usize = 4_096`
- Helper: `validate_env_token(field: &'static str, value: &str, max_bytes: usize) -> Result<(), ArlogError>` requiring `1..=max_bytes` ASCII `[A-Za-z0-9._-]`.

### 3.2 Domain Types (`src/core/domain/{event,state}.rs`)
- `EnvFingerprint { pub os: String, pub arch: String, #[serde(default, skip_serializing_if = "Option::is_none")] pub toolchain: Option<String> }`
  - `validate(&self) -> Result<(), ArlogError>`: validates `os`, `arch` via `validate_env_token`; validates optional `toolchain` (non-blank, trimmed, `<= 256 B`, no control or BiDi chars); verifies `serde_json::to_vec(self)?.len() <= MAX_ENV_FINGERPRINT_BYTES`.
  - `display_token(&self) -> String`: `"{os}/{arch} ({toolchain})"` or `"{os}/{arch}"`.
- Additive on `EventDetail::Proof`:
  - `#[serde(default, skip_serializing_if = "Option::is_none")] env_fingerprint: Option<EnvFingerprint>`
- Additive on `TaskRecord`:
  - `#[serde(default, skip_serializing_if = "Option::is_none")] pub latest_proof_env: Option<EnvFingerprint>`
  - `#[serde(default, skip_serializing_if = "Option::is_none")] pub latest_proof_machine_id: Option<String>`
- Additive on `Config`:
  - `#[serde(default, skip_serializing_if = "is_false")] pub require_local_env_proof: bool` (default `false`).
- Additive on `ProofDetail`:
  - `#[serde(skip_serializing_if = "Option::is_none")] pub env_fingerprint: Option<EnvFingerprint>`
  - `#[serde(skip_serializing_if = "Option::is_none")] pub machine_id: Option<String>`
- Additive on `RiskFlagCode`: `CrossEnvProofMismatch` (`RiskSeverity::Medium`, serialized `CROSS_ENV_PROOF_MISMATCH`).

### 3.3 Outbound Ports (`src/core/ports/outbound.rs`)
- `pub trait EnvironmentProvider`:
  - `fn capture_environment(&self) -> Option<EnvFingerprint>;`
  - `pub struct NoopEnvironmentProvider` returns `None`; blanket impls for `&T` and `Arc<T>`.
- Additive default method on `LedgerWriteTx`:
  - `fn load_machine_registry(&mut self) -> Result<Option<MachineRegistry>, ArlogError> { Ok(None) }`
  - Implemented on `FileWriteTx` by reading `.arlog/machines.json` lock-free under the already-held exclusive `.arlog/lock` (zero nested locking, zero TOCTOU race).

### 3.4 Services & Projectors
- `CommandService<S, C, R, H, V, W = NoopWorkspaceStateProvider, A = NoopEventSigner, E = NoopEnvironmentProvider, SV = NoopSignatureVerifier>` adds `with_v2_ports(...)`, keeping all prior constructors 100% source-compatible.
- `build_audit_digest_with_context(..., local_env: Option<&EnvFingerprint>, req)` and `QueryService::get_audit_digest_with_context(...)`, keeping prior signatures intact.
- `TextProjector::with_local_env(self, local_env: Option<EnvFingerprint>) -> Self` (becomes `Clone`, keeps `new()` and `with_tz_offset_secs()`).

## 4. Data Layout / Execution Mechanics

1. **BLAKE3 Chain Backward Compatibility:**
   - `EventDetail::Proof::env_fingerprint` uses `#[serde(default, skip_serializing_if = "Option::is_none")]`; all `v1.0–v1.4` and Slice 22 proofs (`env_fingerprint: None`) serialize identically and produce identical BLAKE3 hashes.
2. **Bounded Toolchain Probing (`src/adapters/outbound/env.rs`):**
   - `OsEnvironmentProvider` caches one `EnvFingerprint` via `OnceLock<EnvFingerprint>` per instance (rebuilt on `WorkspaceRuntime::reload_config_if_changed()`).
   - `os = std::env::consts::OS`, `arch = std::env::consts::ARCH`.
   - Checks regular non-symlink manifest files in workspace root in fixed precedence: `Cargo.toml` (`rustc --version`, fallback `cargo --version`), `go.mod` (`go version`), `package.json` (`node --version`), `pyproject.toml` (`python3 --version`).
   - Runs subprocess strictly outside `.arlog/lock` with cleared env + minimal safe allowlist, `stdin(null)`, `stderr(null)`, `process_group(0)` on Unix with RAII SIGTERM/SIGKILL guard (`timeout = 2s`), bounded stdout reader (`<= 4096 B`). Any failure, timeout, or non-zero exit degrades cleanly to `toolchain: None`. First non-empty line is stripped of control/BiDi chars and UTF-8 truncated to `<= 256 B`; if full JSON exceeds `512 B`, `toolchain` degrades to `None`.
3. **Proof Capture & `COMPLETED` Validation Flow (`src/core/services/command.rs`):**
   - `run_proof_with_timeout`: captures `env_fingerprint` strictly outside `.arlog/lock` after non-timed-out proof execution; validates `fp.validate()?` before signing/persisting.
   - `append_event_with_model`: when `needs_git_freshness` is true and `require_local_env_proof` is true, captures `current_env` strictly outside `.arlog/lock`.
   - Inside `with_write_tx`, `validate_completion_evidence` loads `registry = tx.load_machine_registry()?` once (lock-free under existing exclusive tx lock) and validates every cited `Proof` (`Proof` or every item in `ProofSet`):
     1. Existing checks: `verified_by_os == true`, `exit_code == 0`, `stage == Green`, `proof_task == task`, latest/post-fail ordering.
     2. Envelope & hash check: `proof_ev.validate_envelope()?` and `hasher.verify_event_hash(&proof_ev)?` (fails closed with `HashChainMismatch` on tamper).
     3. Attestation check:
        - If `proof_ev.machine_id.is_some() || proof_ev.attestation.is_some()`: require `registry.is_some()` and `sig_verifier.verify_event_attestation(&proof_ev, reg)? == AttestationStatus::Verified { .. }`, else fail closed with `SignatureVerificationFailed`.
        - If `proof_ev.machine_id.is_none() && proof_ev.attestation.is_none()` and `registry.is_some()`: fail closed with `SignatureVerificationFailed` (enrolled workspace never accepts unattested proofs).
     4. Remote clean-Git check: if `is_remote` (`proof_ev.machine_id.as_deref().is_some_and(|m| local_machine_id != Some(m))`), require both `proof_git_state` and `current_workspace_state` to be `Some(GitStateBinding::Git { head_sha: Some(_), is_dirty: false, digest_truncated: false, mutated_during_proof: false, .. })`, else fail closed with `StaleProof`; then run `validate_proof_git_freshness`.
     5. Local-env policy check: if `require_local_env_proof`, require `current_env == Some(local)` and `proof.env_fingerprint == Some(local)`, else fail closed with `StaleProof`.
4. **Audit & Projection Rendering:**
   - `AuditDigest`: when `local_env` is `Some(local)`, emit grouped per-task `RiskFlagCode::CrossEnvProofMismatch` (`Medium`) for scoped proofs where `env_fingerprint == Some(p)` and `p != local`, skipping non-cited proofs superseded by a strictly newer same-task OS-verified GREEN proof whose `env_fingerprint == Some(local)`. Never flips `integrity_ok`.
   - `dashboard`, `handoff`, `task_handoff`, `markdown`, `format_event_line`: render `env_fingerprint` and flag `CROSS-ENV MISMATCH` / `cross_env_mismatch: true` when `local_env` differs, preserving all byte budgets (`<= 16 KiB` handoff, `512..=8192 B` task handoff) and ANSI/BiDi/YAML sanitization.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Oversized `EnvFingerprint` (`> 512 B` JSON or field cap) | `EnvFingerprint::validate()` | Reject with `InvalidInput` before signing/persistence | O(512 B) |
| Control/BiDi/ANSI injection in `os`/`arch`/`toolchain` | `validate_env_token` + `contains_bidi_char` + projector sanitization | Reject on ingress (`InvalidInput`); neutralize on projection | O(256 B) |
| Hanging or flooding toolchain probe binary (`rustc`/`node`) | `2s` timeout + Unix process-group kill + `4096 B` pipe cap | Kill child group, degrade cleanly to `toolchain: None` | <= 2s, 4 KiB |
| Forged/tampered/untrusted/revoked remote proof cited in `COMPLETED` | `verify_event_hash` + `verify_event_attestation` under exclusive tx lock | Fail closed with `HashChainMismatch` or `SignatureVerificationFailed`; zero mutation | O(event <= 64 KiB) |
| Unattested proof cited in enrolled workspace `COMPLETED` | `registry.is_some()` + `attestation.is_none()` check | Fail closed with `SignatureVerificationFailed` | O(1) |
| Remote attested proof on dirty tree, non-Git, or mismatched `HEAD` | Remote clean-commit guard + `validate_proof_git_freshness` | Fail closed with `StaleProof` | O(1) |
| Cross-env proof cited while `require_local_env_proof: true` | `proof_env != local_env` or `None` check | Fail closed with `StaleProof` | O(512 B) |
| Nested lock deadlock reading `machines.json` inside `with_write_tx` | Lock-free `LedgerWriteTx::load_machine_registry()` | Reads directly under held exclusive lock; zero nested acquire | O(64 KiB) |
| Legacy `v1.0–v1.4` proof (`env_fingerprint: None`) verified or completed in unenrolled repo | `skip_serializing_if = "Option::is_none"` | Identical BLAKE3 hash; passes `verify` and `COMPLETED` cleanly | O(1) |

## 6. Falsifiable Acceptance Oracles

1. **O1 — `v1.0–v1.4` Proof Hash Continuity:** A legacy `EventDetail::Proof` with `env_fingerprint: None` omits `env_fingerprint` from JSON and produces the exact same BLAKE3 hash; `EnvFingerprint::validate()` rejects `> 512 B`, empty/invalid `os`/`arch`, and control/BiDi chars in `toolchain`.
2. **O2 — Bounded `OsEnvironmentProvider` & Stamping:** Running a proof through `WorkspaceRuntime` / `OsEnvironmentProvider` stamps `env_fingerprint` (`os == std::env::consts::OS`, `arch == std::env::consts::ARCH`, optional `toolchain` <= 256 B, total JSON <= 512 B) onto `EventDetail::Proof`, `TaskRecord.latest_proof_env`, and `ProofDetail.env_fingerprint`.
3. **O3 — Remote Attested Green Proof Accepted on Matching Clean Git Commit:** Machine A signs a clean-tree GREEN proof on commit `H` (`macos/aarch64`); Machine B (`linux/x86_64`, `require_local_env_proof: false`) completes the task referencing Machine A's proof on clean commit `H` and succeeds.
4. **O4 — Remote Proof Fail-Closed on Dirty Tree, Commit Mismatch, Forgery, Revocation, or Unattested Claim:**
   - Dirty local tree or dirty remote proof -> `StaleProof`.
   - Different Git `HEAD` -> `StaleProof`.
   - Tampered proof signature / unknown machine / revoked machine / unattested proof in enrolled workspace -> `SignatureVerificationFailed` (or `HashChainMismatch` on payload tamper).
5. **O5 — Opt-In `Config.require_local_env_proof`:** Setting `"require_local_env_proof": true` in `.arlog/config.json` rejects cross-env proofs and `env_fingerprint: None` proofs with `StaleProof`, and accepts a proof whose `env_fingerprint` matches local `EnvironmentProvider`.
6. **O6 — `AuditDigest` `CrossEnvProofMismatch` (`Medium`) & Superseding:** `build_audit_digest_with_context` (and MCP `arlog_get_audit_digest`) emits `RiskFlagCode::CrossEnvProofMismatch` (`Medium`, `integrity_ok: true`) for mismatched proofs, and suppresses it when a non-cited mismatched proof is superseded by a strictly newer same-task matching-env OS-verified GREEN proof.
7. **O7 — Projections & Byte Budgets:** `dashboard`, `handoff` (`<= 16 KiB`), `task_handoff` (`512..=8192 B`), `markdown`, and `format_event_line` display `env_fingerprint` and flag cross-env mismatch when `local_env` differs, neutralizing hostile control/BiDi/ANSI characters.
8. **O8 — Quality Gate & Hexagonal Purity:** `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` exits `0`, `#![forbid(unsafe_code)]`, zero `std::fs`/`std::process` imports in `src/core/`, and zero changes to `Cargo.toml`.
