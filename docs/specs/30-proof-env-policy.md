# Spec 30 — Configurable Proof Environment Scrubbing & Provenance (`v2.2.0`, Slice 30)

## 1. Metadata & Ownership Mode

| Field | Value |
| :--- | :--- |
| **Status** | `LOCKED` (approved under user full-auto directive) |
| **Owner Mode** | `agent-delegated` |
| **Linked Brief** | `docs/briefs/30-v2-2-proof-env-and-suite-gate.md` |
| **Target Paths** | `src/core/domain/{bounds.rs,policy.rs,mod.rs,event.rs,state.rs,presets.rs}`, `src/core/services/{command.rs,diagnostics/mod.rs,diagnostics/audit.rs}`, `src/adapters/outbound/{verifier/mod.rs,verifier/process.rs,env.rs}`, `src/adapters/inbound/{cli/workspace.rs,cli/handlers.rs,mcp/tools.rs}`, `tests/v2_2_proof_env.rs` |
| **New Crates** | None (`Cargo.toml` unchanged; ADR-001 / ADR-0009 compliant) |

## 2. Scope & Explicit Non-Goals

- **In Scope:** Machine-local `proof_env` policy in `.arlog/config.json`, pure core env resolution + Hard Deny floor, backward-compatible Safe Baseline + preset `passthrough` extras, unified env policy for `OsProofVerifier` and `OsEnvironmentProvider`, additive `Proof` provenance fields (`env_scrubbed`, `env_passed_keys`), `ProofDetail` surfacing, ephemeral `RED`-proof scrubbing hints, and `RiskFlagCode::ProofEnvUnscrubbed` in `arlog_get_audit_digest`.
- **Explicit Non-Goals (Deferred to Slice 31):** `required_completion_suite`, canonical command identity (`cmd_blake3`), `REQUIRED_SUITE_INCOMPLETE`, `MISSING_REQUIRED_SUITE_PROOF`, `completion_gate` handoff projection, embedded `arlog-ops` skill updates, and `v2.2.0` version bump/release polish.

## 3. Public Contracts & Constants

### 3.1 Compile-Time Bounds (`src/core/domain/bounds.rs`)

```rust
pub const MAX_PROOF_ENV_PASSTHROUGH: usize = 64;
pub const MAX_PROOF_ENV_EXTRA_DENY: usize = 64;
pub const MAX_PROOF_ENV_KEY_BYTES: usize = 128;
pub const MIN_PROOF_ENV_DENY_LITERAL_BYTES: usize = 2;
pub const MAX_PROOF_ENV_PASSED_KEYS: usize = 128;
pub const MAX_PROOF_ENV_PASSED_KEYS_BYTES: usize = 2_048;
pub const PROOF_ENV_SCRUB_RED_HINT: &str =
    "Env scrubbing active; add required variable names to .arlog/config.json -> proof_env.passthrough";
```

### 3.2 Pure Policy Module (`src/core/domain/policy.rs`, zero OS imports)

```rust
/// Built-in Safe Baseline (25 vars: all 22 existing allowlist vars + 3 POSIX defaults,
/// plus Windows system roots when `cfg!(windows)` is active).
pub const SAFE_ENV_BASELINE: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "TMPDIR", "TEMP", "TMP",
    "TERM", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "NO_COLOR", "CI",
    "SSL_CERT_FILE", "SSL_CERT_DIR",
    "CARGO_HOME", "RUSTUP_HOME", "GOPATH", "GOMODCACHE", "VIRTUAL_ENV", "NODE_PATH",
    "XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME",
];
pub const WINDOWS_SAFE_ENV_BASELINE: &[&str] = &["USERPROFILE", "SYSTEMROOT"];

/// Non-bypassable Hard Deny List (always matched case-insensitively).
pub const HARD_DENY_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "BASH_ENV", "ENV", "CDPATH", "ARLOG_PASSPHRASE",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofEnvMode { #[default] Scrub, Inherit }

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProofEnvPolicy {
    #[serde(default)]
    pub mode: ProofEnvMode,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub passthrough: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_deny: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEnv<V> {
    pub pairs: Vec<(String, V)>,
    pub env_scrubbed: bool,
    pub passed_keys: Vec<String>,
}

impl ProofEnvPolicy {
    pub fn is_default(&self) -> bool;
    pub fn validate(&self) -> Result<(), ArlogError>;
    pub fn is_key_allowed(&self, key: &str, case_insensitive: bool) -> bool;
    pub fn resolve_allowed_env<V, I>(&self, host_vars: I, case_insensitive: bool) -> ResolvedEnv<V>
    where I: IntoIterator<Item = (String, V)>;
}

pub fn is_hard_denied_env_key(key: &str) -> bool;
pub fn validate_env_key_name(field: &'static str, key: &str) -> Result<(), ArlogError>;
pub fn validate_extra_deny_pattern(pattern: &str) -> Result<(), ArlogError>;
pub fn validate_env_passed_keys(env_scrubbed: Option<bool>, keys: &[String]) -> Result<(), ArlogError>;
```

### 3.3 Additive Config, Event, Execution & Diagnostic Contracts

- **`Config` (`src/core/domain/state.rs`):** Add `#[serde(default, skip_serializing_if = "ProofEnvPolicy::is_default")] pub proof_env: ProofEnvPolicy`. `Config::validate()` invokes `self.proof_env.validate()?`.
- **Presets (`src/core/domain/presets.rs`):** Populate `cfg.proof_env.passthrough`:
  - `Rust`: `["CARGO_TARGET_DIR", "RUSTUP_TOOLCHAIN", "SCCACHE_DIR"]`
  - `Go`: `["GOCACHE", "GONOSUMDB", "GOPROXY", "GOROOT"]`
  - `Node`: `["NODE_ENV", "NPM_CONFIG_CACHE", "NVM_DIR", "PNPM_HOME"]`
  - `Python`: `["PIP_CACHE_DIR", "PYTHONPATH", "UV_CACHE_DIR"]`
- **`EventDetail::Proof` (`src/core/domain/event.rs`):** Add strictly additive fields:
  - `#[serde(default, skip_serializing_if = "Option::is_none")] pub env_scrubbed: Option<bool>`
  - `#[serde(default, skip_serializing_if = "Vec::is_empty")] pub env_passed_keys: Vec<String>`
  - `EventDetail::validate()` calls `validate_env_passed_keys(*env_scrubbed, env_passed_keys)?`.
- **`ProofExecutionResult` (`src/core/domain/state.rs`):** Add `pub env_scrubbed: Option<bool>` and `pub env_passed_keys: Vec<String>` (propagated into `EventDetail::Proof` in `CommandService::run_proof`).
- **`ProofDetail` (`src/core/services/diagnostics/mod.rs`):** Add `#[serde(skip_serializing_if = "Option::is_none")] pub env_scrubbed: Option<bool>`, `#[serde(skip_serializing_if = "Vec::is_empty")] pub env_passed_keys: Vec<String>`, and `#[serde(skip_serializing_if = "Option::is_none")] pub hint: Option<String>` (`Some(PROOF_ENV_SCRUB_RED_HINT)` iff `stage == ProofStage::Red && env_scrubbed == Some(true)`).
- **`RiskFlagCode` (`src/core/services/diagnostics/audit.rs`):** Add `ProofEnvUnscrubbed` (`"PROOF_ENV_UNSCRUBBED"`, `RiskSeverity::Medium`), grouped per task for scoped `Proof` events with `env_scrubbed == Some(false)`.

## 4. Data Layout & Execution Mechanics

1. **Key & Pattern Validation (`ProofEnvPolicy::validate`):**
   - `passthrough.len() <= 64`, `extra_deny.len() <= 64`.
   - `validate_env_key_name`: `1..=128` bytes, starts with ASCII `[A-Za-z_]`, remaining bytes `[A-Za-z0-9_]` (forbids `=`, `*`, NUL, whitespace, control, BiDi).
   - `passthrough` rejects any key where `is_hard_denied_env_key(key)` is true (ASCII case-insensitive comparison against `HARD_DENY_ENV_KEYS`).
   - `validate_extra_deny_pattern`: `1..=128` bytes; accepts either (a) exact `validate_env_key_name`, (b) prefix wildcard `PREFIX*` (`PREFIX` starts with `[A-Za-z_]`, len `>= 2`, bytes `[A-Za-z0-9_]`), or (c) suffix wildcard `*SUFFIX` (`SUFFIX` len `>= 2`, bytes `[A-Za-z0-9_]`). Rejects `*`, `**`, `*A*`, `A*B`, or `< 2` literal bytes. Hard Deny keys inside `extra_deny` are accepted as harmlessly redundant.
2. **Deterministic Policy Evaluation (`resolve_allowed_env`):**
   - Decision order per `(key, val)`:
     1. Reject if `validate_env_key_name("", &key).is_err()`.
     2. Reject if `is_hard_denied_env_key(&key)` (always case-insensitive).
     3. Reject if matched by any `extra_deny` entry (exact / `starts_with` / `ends_with`, case-insensitive iff `case_insensitive == true`).
     4. If `mode == Inherit`: allow.
     5. If `mode == Scrub`: allow iff `key` matches `SAFE_ENV_BASELINE` (plus `WINDOWS_SAFE_ENV_BASELINE` when `case_insensitive == true`) or `passthrough`.
   - Collect allowed entries in a `BTreeMap<String, (String, V)>` keyed by canonical sort key (`key.to_ascii_uppercase()` if `case_insensitive`, else `key.clone()`) so ordering is deterministic and duplicate case-colliding keys deduplicate cleanly.
   - `env_scrubbed = matches!(self.mode, ProofEnvMode::Scrub)`.
   - If `env_scrubbed`: populate `passed_keys` from sorted keys while enforcing `passed_keys.len() < MAX_PROOF_ENV_PASSED_KEYS` and `total_bytes + key.len() <= MAX_PROOF_ENV_PASSED_KEYS_BYTES`; if `Inherit`, `passed_keys` is always empty.
3. **OS Adapter Wiring (`OsProofVerifier`, `OsEnvironmentProvider`, `WorkspaceRuntime`):**
   - Both `OsProofVerifier` and `OsEnvironmentProvider` accept `.with_proof_env(policy: ProofEnvPolicy) -> Result<Self, ArlogError>` (validating before storing; default `ProofEnvPolicy::default()`).
   - Before spawning child processes, both iterate `std::env::vars_os()`, drop any entry whose key fails `OsString::into_string()` (fail-closed on uninspectable keys), pass `(String, OsString)` to `policy.resolve_allowed_env(..., cfg!(windows))`, invoke `cmd.env_clear()`, and apply `.envs(resolved.pairs)`.
   - `OsEnvironmentProvider::probe_command_first_line` subsequently sets `.env("LC_ALL", "C").env("LANG", "C")` to keep version parsing locale-independent.
   - `WorkspaceRuntime::open_with_tz_override` and `reload_config_if_changed` pass `config.proof_env.clone()` into both `OsEnvironmentProvider` and `OsProofVerifier`.
4. **Ephemeral `RED` Hint Surfaces:**
   - MCP `arlog_run_proof`: include `"hint": PROOF_ENV_SCRUB_RED_HINT` when `stage == Red && env_scrubbed == Some(true)`.
   - MCP `arlog_run_proof_suite`: include `"hint": PROOF_ENV_SCRUB_RED_HINT` when `!res.passed` and the failing step event has `env_scrubbed == Some(true)`.
   - CLI `arlog prove`: write `hint: <PROOF_ENV_SCRUB_RED_HINT>\n` to `stderr` when any recorded proof exits `RED` with `env_scrubbed == Some(true)`.
5. **BLAKE3 Hash-Chain Compatibility:** `Blake3Hasher` hashes `serde_json::to_vec(&event.detail)`. Legacy `v1.0–v2.1` proofs deserialize with `env_scrubbed: None, env_passed_keys: []` and omit both keys on serialization, producing bit-identical digests.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Host env contains `AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, `CUSTOM_TOKEN` | `ProofEnvMode::Scrub` allowlist check | Omitted from child env & `env_passed_keys`; zero values persisted | `0` leaked bytes |
| Config puts `LD_PRELOAD` or `arlog_passphrase` in `passthrough` | `ProofEnvPolicy::validate()` case-insensitive Hard Deny check | Fail fast with `ArlogError::InvalidInput` (CLI exit `2`) | `O(64)` check; zero spawn |
| Host env has `ARLOG_PASSPHRASE` or `DYLD_INSERT_LIBRARIES` under `mode: "inherit"` | `is_hard_denied_env_key` floor in `resolve_allowed_env` | Always stripped before `cmd.envs(...)`; never reaches child | `O(N)` host vars |
| Non-UTF-8 env var key on Unix | `OsString::into_string()` returns `Err` in adapter | Dropped fail-closed in both `scrub` and `inherit` modes | `0` bytes passed |
| Unknown field typo in `proof_env` (e.g., `"pass_through"`) | `#[serde(deny_unknown_fields)]` on `ProofEnvPolicy` | Fail fast with `ArlogError::Serialization` on config load | Bounded by `MAX_CONFIG_JSON_BYTES` |
| Oversized `passthrough` (>64), `extra_deny` (>64), or bad wildcard (`*`, `A*B`, `*X`) | `ProofEnvPolicy::validate()` before allocation | Fail fast with `ArlogError::InvalidInput` | Bounded pre-spawn |
| Forged/corrupted ledger event with `env_scrubbed: false` + non-empty `env_passed_keys`, or >128 keys / >2048 B / unsorted / Hard Deny key | `validate_env_passed_keys` in `EventDetail::validate()` | Rejected with `ArlogError::InvalidInput` | `<= 2,048` B keys |
| Proof exits `RED` under `scrub` | `stage == Red && env_scrubbed == Some(true)` | Persists pure redacted `output_snippet`; emits ephemeral hint on MCP/CLI/`ProofDetail` | `0` extra ledger bytes |

## 6. Falsifiable Acceptance Oracles

1. **Default & Legacy Config Compat:** Deserializing a `v2.1` `config.json` without `proof_env` yields `ProofEnvPolicy { mode: Scrub, passthrough: [], extra_deny: [] }` and re-serializes without a `proof_env` key; unknown key inside `proof_env` fails deserialization.
2. **Scrub Filtering:** `resolve_allowed_env` in `Scrub` mode drops `AWS_SECRET_ACCESS_KEY`, `OPENAI_API_KEY`, and `CUSTOM_UNLISTED`, preserves `PATH`/`HOME`/`CARGO_HOME` + configured `passthrough`, and returns sorted unique `passed_keys` with `env_scrubbed == true`.
3. **Hard Deny Floor (Both Modes):** `ProofEnvPolicy::validate()` rejects `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, and `arlog_passphrase` in `passthrough`, accepts them in `extra_deny`, and `resolve_allowed_env` strips all 8 `HARD_DENY_ENV_KEYS` even in `Inherit` mode (where `passed_keys` is empty and `env_scrubbed == false`).
4. **`extra_deny` Patterns:** Exact (`CI`), prefix (`AWS_*`), and suffix (`*_SECRET`) entries block matching keys in both `Scrub` and `Inherit`; invalid patterns (`*`, `**`, `*A`, `A*`, `A*B`, `FOO=BAR`) fail validation.
5. **Preset Wiring:** `build_preset_config` for `rust`, `go`, `node`, `python` populates the exact documented `proof_env.passthrough` extras and passes `Config::validate()`.
6. **Live Process Isolation & Provenance (`tests/v2_2_proof_env.rs`):** Spawning a real proof command with dummy host secret env vars confirms: (a) child cannot observe secret in `scrub` mode, `env_scrubbed == Some(true)`, `env_passed_keys` excludes secret and contains no values in `events.jsonl`; (b) adding an explicit custom var to `passthrough` makes it visible to the child and lists its key in `env_passed_keys` and `arlog_get_proof_detail`; (c) `mode: "inherit"` exposes ordinary custom vars while still stripping `ARLOG_PASSPHRASE` and `extra_deny` (`DUMMY_*`), records `env_scrubbed == Some(false)` with empty `env_passed_keys`, and emits `RiskFlagCode::ProofEnvUnscrubbed` (`MEDIUM`) in `arlog_get_audit_digest`.
7. **RED Hint & Output Fidelity:** A failing proof under `scrub` returns the `hint` in `arlog_run_proof`, `arlog_run_proof_suite`, `arlog_get_proof_detail`, and `arlog prove` stderr, while `EventDetail::Proof.output_snippet` does not contain the hint text; a failing proof under `inherit` omits `hint`.
8. **Toolchain Probe Parity & Legacy Chain Compat:** `OsEnvironmentProvider::with_proof_env` applies the configured `proof_env` policy; a pre-v2.2 JSONL `Proof` event without `env_scrubbed`/`env_passed_keys` verifies with identical BLAKE3 hash under `Blake3Hasher`.
