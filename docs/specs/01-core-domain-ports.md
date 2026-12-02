# Spec 01: Core Domain, Typed Errors & Port Contracts

## 1. Metadata & Ownership Mode

- **Status:** `LOCKED`
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/01-core-domain-ports.md`
- **Target Paths:** `Cargo.toml`, `src/lib.rs`, `src/error.rs`, `src/core/mod.rs`, `src/core/domain/{mod.rs, bounds.rs, event.rs, state.rs}`, `src/core/ports/{mod.rs, inbound.rs, outbound.rs}`
- **Approved Crates (ADR-001):** `serde` (`derive`), `serde_json`, `thiserror`, `zeroize`

## 2. Scope & Explicit Non-Goals

- **In Scope:** Pure Rust domain ADTs (`Event`, `EventDetail`, `CompletionEvidence`, `SessionState`, `Config`, `BranchMeta`, `SaeRateWindow`), compile-time upper bounds, deterministic validation + SAE window math, unified `ArlogError`, inbound/outbound port traits (GAT `LedgerWriteTx`, `Zeroizing<String>` write boundaries), and base crate safety/release profile (`#![forbid(unsafe_code)]`, `panic = "unwind"`).
- **Explicit Non-Goals:** Concrete adapter implementations (`02`–`04`, `06`), CQRS services & replay (`05`), CLI & MCP adapters (`07`–`08`), filesystem or OS process calls.

## 3. Public Contracts & Constants

### 3.1 Compile-Time Bounds (`src/core/domain/bounds.rs`)

```rust
pub const SCHEMA_VERSION_V1: u16 = 1;
pub const GENESIS_HASH: &str = "GENESIS";
pub const VERIFIER_ACTOR: &str = "arlog-verifier";
pub const DEFAULT_BRANCH: &str = "main";

pub const MAX_EVENT_BYTES: usize = 65_536;          // 64 KB serialized JSONL cap
pub const MAX_PROOF_OUTPUT_BYTES: usize = 16_384;   // 16 KB captured proof snippet
pub const DEFAULT_PROOF_TIMEOUT_SECS: u64 = 60;
pub const MAX_PROOF_TIMEOUT_SECS: u64 = 3_600;
pub const LOCK_TIMEOUT_SECS: u64 = 5;
pub const LOG_ROTATION_BYTES: u64 = 5_242_880;      // 5 MB segment threshold
pub const SAE_MAX_EVENTS_PER_WINDOW: u64 = 10;
pub const SAE_WINDOW_SECS: u64 = 60;

pub const MAX_BRANCH_NAME_BYTES: usize = 64;
pub const MAX_ID_BYTES: usize = 128;
pub const MAX_HUMAN_OPTIONS: usize = 16;
pub const MAX_ALLOWLIST_RULES: usize = 128;
pub const MAX_ARG_PREFIXES_PER_RULE: usize = 32;
pub const MAX_REDACT_PATTERNS: usize = 64;
pub const MAX_PATTERN_BYTES: usize = 256;
pub const MAX_LOG_ROTATION_BYTES: u64 = 104_857_600; // 100 MB upper cap
```

### 3.2 Domain Types (`src/core/domain/event.rs` & `state.rs`)

- **`Event`** (`Serialize, Deserialize, Debug, Clone, PartialEq, Eq`): `schema_version: u16`, `id: String`, `seq: u64`, `ts: String` (RFC3339 UTC), `session: String`, `branch: String`, `actor: String`, `prev_hash: String`, `hash: String`, `#[serde(flatten)] detail: EventDetail`.
- **`EventDetail`** (`#[serde(tag = "type", content = "payload", rename_all = "snake_case")]`):
  - `Intent { goal: String }`
  - `Rationale { decision: String, reason: String }`
  - `ToolCall { tool: String, target: Option<String>, cmd: Option<String>, exit_code: Option<i32>, summary: String, err: Option<String> }`
  - `FileDiff { path: String, added: u32, removed: u32, summary: String }`
  - `Proof { task: String, cmd: String, exit_code: i32, stage: ProofStage, output_snippet: String, verified_by_os: bool }`
  - `StateUpdate { task: String, status: TaskStatus, evidence: Option<CompletionEvidence>, note: Option<String> }`
  - `HumanRequest { request_id: String, task: String, intent: A2HIntent, question: String, options: Vec<String>, blocking: bool }`
  - `HumanDecision { request_id: Option<String>, task: Option<String>, decision: String, rationale: String, authority_tier: AuthorityTier, session_id: String, supersedes_seq: Option<u64>, #[serde(default)] is_proof_waiver: bool }`
  - `SecurityAudit { violation_type: SecurityViolation, attempted_action: String, reason: String, suppressed_count: Option<u64> }`
- **Value Enums** (`Copy, Clone, PartialEq, Eq, Debug, Serialize, Deserialize`):
  - `A2HIntent` (`SCREAMING_SNAKE_CASE`): `Inform | Collect | Authorize | Escalate`
  - `AuthorityTier` (`SCREAMING_SNAKE_CASE`): `AgentRecorded | HumanCli`
  - `SecurityViolation` (`SCREAMING_SNAKE_CASE`, also `PartialOrd, Ord`): `AllowlistDenied | ProofTimeout | ProofFailed | UnauthorizedHardGate | HumanDecisionOverrideAttempt | PayloadLimitExceeded | TornTailRecovered`
  - `ProofStage` (`SCREAMING_SNAKE_CASE`): `Red | Green`
  - `TaskStatus` (`SCREAMING_SNAKE_CASE`): `Pending | InProgress | Completed | Blocked | Failed`
  - `CompletionEvidence` (`#[serde(tag = "kind", rename_all = "snake_case")]`): `Proof { seq: u64 } | HumanWaiver { decision_seq: u64 }`
- **State & Config (`src/core/domain/state.rs`):**
  - `SessionState`: `schema_version: u16`, `session_id: String`, `branch: String`, `parent_branch: Option<String>`, `fork_seq: Option<u64>`, `anchor_hash: String`, `last_seq: u64`, `last_hash: String`, `current_goal: Option<String>`, `tasks: BTreeMap<String, TaskRecord>`, `pending_gates: BTreeMap<String, PendingHumanGate>`, `decisions: BTreeMap<u64, RecordedDecision>`, `sae_windows: BTreeMap<SecurityViolation, SaeRateWindow>`, `halted: bool`, `halt_reason: Option<String>`.
  - `TaskRecord`: `status: TaskStatus`, `latest_proof_seq: Option<u64>`, `latest_proof_stage: Option<ProofStage>`, `latest_proof_verified: bool`, `latest_rationale_seq: Option<u64>`, `modified_files: Vec<String>`, `attempts: u32`, `last_error: Option<String>`, `completion_evidence: Option<CompletionEvidence>`.
  - `PendingHumanGate`: `request_id: String`, `task: String`, `intent: A2HIntent`, `question: String`, `options: Vec<String>`, `blocking: bool`, `requested_seq: u64`.
  - `RecordedDecision`: `seq: u64`, `request_id: Option<String>`, `task: Option<String>`, `authority_tier: AuthorityTier`, `session_id: String`, `is_proof_waiver: bool`, `superseded_by: Option<u64>`.
  - `SaeRateWindow`: `window_start_secs: u64`, `count: u64`, `suppressed_count: u64` + `SaeDecision { Allow { flushed_suppressed: u64 }, Suppress { suppressed_count: u64 } }`.
  - `BranchMeta`: `session_id: String`, `branch: String`, `parent_branch: Option<String>`, `fork_seq: Option<u64>`, `anchor_hash: String`.
  - `Config`: `schema_version: u16`, `allowlist: Vec<AllowlistRule>`, `custom_redact_patterns: Vec<String>`, `lock_timeout_secs: u64`, `log_rotation_bytes: u64` (`AllowlistRule`: `program: String`, `allowed_arg_prefixes: Vec<String>`, `timeout_secs: Option<u64>`).
  - `ProofExecutionResult`: `exit_code: i32`, `output_snippet: String`, `timed_out: bool`, `truncated: bool`.
  - Secret-bearing command DTOs: `HumanRequestInput` (`request_id: String`, `task: String`, `intent: A2HIntent`, `question: Zeroizing<String>`, `options: Vec<Zeroizing<String>>`, `blocking: bool`) and `HumanDecisionInput` (`request_id: Option<String>`, `task: Option<String>`, `decision: Zeroizing<String>`, `rationale: Zeroizing<String>`, `authority_tier: AuthorityTier`, `supersedes_seq: Option<u64>`, `is_proof_waiver: bool`).

### 3.3 Unified Error Taxonomy (`src/error.rs`)

`#[derive(Debug, thiserror::Error)] pub enum ArlogError` with variants:
`AlreadyInitialized`, `NotInitialized`, `InvalidInput { field: &'static str, reason: &'static str }`, `PayloadLimitExceeded { size_bytes: usize, max_bytes: usize }`, `UnsupportedSchemaVersion { found: u16, expected: u16 }`, `BranchNotFound { branch: String }`, `BranchAlreadyExists { branch: String }`, `BranchHalted { branch: String, reason: String }`, `EventNotFound { branch: String, seq: u64 }`, `MissingVerificationProof { task: String }`, `InvalidCompletionEvidence { task: String, reason: &'static str }`, `TaskBlockedByHumanGate { task: String, request_id: String }`, `UnauthorizedAuthority { required: AuthorityTier, actual: AuthorityTier }`, `VerifierImpersonation { actor: String }`, `AllowlistDenied { cmd: String }`, `ProofTimeout { cmd: String, timeout_secs: u64 }`, `ProofExecutionFailed { cmd: String, reason: String }`, `RateLimitExceeded { violation: SecurityViolation, suppressed_count: u64 }`, `LockTimeout { timeout_secs: u64 }`, `CorruptLedger { branch: String, seq: Option<u64>, reason: String }`, `HashChainMismatch { branch: String, seq: u64, expected: String, found: String }`, `Serialization { context: &'static str, #[source] source: serde_json::Error }`, `Io { context: &'static str, #[source] source: std::io::Error }`.

### 3.4 Port Traits (`src/core/ports/inbound.rs` & `outbound.rs`)

All traits are synchronous (`fn`, no `async fn`). Borrowed views on read/query paths; `Zeroizing<String>` by value on secret-bearing write inputs so raw heap buffers are moved and zeroized on drop.
- **`CommandPort`:** `init_workspace(&self) -> Result<(), ArlogError>`; `set_goal(&self, branch: &str, goal: Zeroizing<String>) -> Result<Event, ArlogError>`; `append_event(&self, branch: &str, actor: &str, caller_tier: AuthorityTier, payload: EventDetail) -> Result<Event, ArlogError>`; `run_proof(&self, branch: &str, task: &str, program: &str, args: &[&str]) -> Result<Event, ArlogError>`; `request_human(&self, branch: &str, actor: &str, req: HumanRequestInput) -> Result<Event, ArlogError>`; `record_human_decision(&self, branch: &str, actor: &str, dec: HumanDecisionInput) -> Result<Event, ArlogError>`; `fork_branch(&self, source_branch: &str, at_seq: u64, new_branch: &str) -> Result<BranchMeta, ArlogError>`.
- **`QueryPort`:** `get_state(&self, branch: &str) -> Result<SessionState, ArlogError>`; `get_recent_events(&self, branch: &str, limit: usize, since_seq: Option<u64>) -> Result<Vec<Event>, ArlogError>`; `get_handoff(&self, branch: &str, tail_limit: usize) -> Result<String, ArlogError>`; `verify_chain(&self, branch: &str) -> Result<u64, ArlogError>`; `replay_at(&self, branch: &str, target_seq: u64) -> Result<SessionState, ArlogError>`; `list_branches(&self) -> Result<Vec<String>, ArlogError>`.
- **`LedgerStore` & `LedgerWriteTx`:**
  - `LedgerStore`: `type WriteTx<'a>: LedgerWriteTx where Self: 'a;` + `init(&self)`, `with_write_tx<F, R>(&self, branch: &str, f: F) -> Result<R, ArlogError> where F: FnOnce(&mut Self::WriteTx<'_>) -> Result<R, ArlogError>`, `read_recent(&self, branch: &str, limit: usize, since_seq: Option<u64>)`, `read_all(&self, branch: &str)`, `load_state(&self, branch: &str)`, `list_branches(&self)`, `active_session_and_branch(&self) -> Result<(String, String), ArlogError>`.
  - `LedgerWriteTx`: `session_id(&self) -> &str`, `branch(&self) -> &str`, `load_state(&mut self) -> Result<SessionState, ArlogError>`, `read_event(&mut self, seq: u64) -> Result<Option<Event>, ArlogError>`, `append_event(&mut self, event: &Event, serialized_line: &[u8]) -> Result<(), ArlogError>`, `save_state(&mut self, state: &SessionState) -> Result<(), ArlogError>`, `create_fork(&mut self, meta: &BranchMeta, initial_state: &SessionState) -> Result<(), ArlogError>`.
- **`Clock`:** `new_ulid(&self) -> String`, `utc_rfc3339(&self) -> String`, `unix_secs(&self) -> u64`.
- **`Redactor`:** `sanitize_text(&self, raw: Zeroizing<String>) -> String`, `sanitize_payload(&self, payload: &mut EventDetail)`.
- **`Hasher`:** `compute_event_hash(&self, event: &Event) -> Result<String, ArlogError>`, `verify_event_hash(&self, event: &Event) -> Result<bool, ArlogError>`.
- **`Projector`:** `to_markdown_session(&self, state: &SessionState, events: &[Event]) -> String`, `to_compact_handoff(&self, state: &SessionState, delta: &[Event]) -> String`, `to_dashboard(&self, state: &SessionState) -> String`.
- **`ProofRunner`:** `execute_proof(&self, program: &str, args: &[&str], timeout_secs: u64, max_output_bytes: usize) -> Result<ProofExecutionResult, ArlogError>`.

## 4. Data Layout & Execution Mechanics

- **Pure Validation Helpers (`src/core/domain/`):**
  - `validate_branch_name(name: &str)`: reject empty, `> MAX_BRANCH_NAME_BYTES`, leading `.` or `-`, trailing `.`, `".."` substring, NTFS reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), or any char outside ASCII `[a-zA-Z0-9._-]`.
  - `validate_identifier(field, val)`: reject empty, `> MAX_ID_BYTES`, or any ASCII control char (`c.is_control()`).
  - `EventDetail::validate(&self)`: enforce `options.len() <= MAX_HUMAN_OPTIONS`; `output_snippet.len() <= MAX_PROOF_OUTPUT_BYTES`; non-empty control-char-free `ToolCall.tool` and `FileDiff.path`; `StateUpdate`: `Completed` requires `evidence.is_some()` with referenced `seq >= 1`, non-`Completed` requires `evidence.is_none()`; `HumanRequest`: `Authorize`/`Escalate` require `blocking == true`; `HumanDecision`: `is_proof_waiver == true` requires `AuthorityTier::HumanCli` and `task.is_some()`.
  - `EventDetail::zeroize_sensitive(&mut self)`: wipes all secret-bearing `String` payloads in place using `zeroize::Zeroize` on drop/error paths; `HumanRequestInput`/`HumanDecisionInput` implement redacted `Debug` (`"[REDACTED_INPUT]"`).
  - `Event::validate_envelope(&self)`: enforce `schema_version == SCHEMA_VERSION_V1`, `seq >= 1`, valid `branch`/`session`/`actor`/`id`/`ts`, `prev_hash` non-empty `<= MAX_ID_BYTES` without control chars, `hash` `<= MAX_ID_BYTES` without control chars, `StateUpdate` evidence `seq < self.seq`, and `detail.validate()`.
  - `validate_serialized_event_size(bytes: &[u8])`: check `bytes.len() <= MAX_EVENT_BYTES` before persistence (returns `PayloadLimitExceeded`).
  - `Config::validate(&self)`: enforce `schema_version == SCHEMA_VERSION_V1`, `allowlist.len() <= MAX_ALLOWLIST_RULES`, `custom_redact_patterns.len() <= MAX_REDACT_PATTERNS` (each non-empty `<= MAX_PATTERN_BYTES`), `lock_timeout_secs` in `1..=60`, `log_rotation_bytes` in `1..=MAX_LOG_ROTATION_BYTES`, every rule has non-empty `program` (`<= MAX_ID_BYTES`, no whitespace/control/`..`/trailing separator, no shell or wrapper like `sh`/`bash`/`cmd`/`env`/`xargs`), `allowed_arg_prefixes.len() <= MAX_ARG_PREFIXES_PER_RULE` (each `<= MAX_ID_BYTES`), and `timeout_secs` in `1..=MAX_PROOF_TIMEOUT_SECS`.
- **Pure State Constructors & SAE Rate-Guard Math (`src/core/domain/state.rs`):**
  - `SessionState::new_root(session_id, branch)`: `schema_version = 1`, `anchor_hash = "GENESIS"`, `last_seq = 0`, `last_hash = "GENESIS"`, empty maps, `halted = false`.
  - `SessionState::from_fork(meta: &BranchMeta, base_state: &SessionState) -> Result<Self, ArlogError>`: validates `meta.branch`, `meta.session_id`, `meta.anchor_hash`, requires `meta.fork_seq == Some(seq)` with `seq >= 1` and `base_state.last_seq == seq`, clones tasks/gates/decisions/goal at `fork_seq`, anchors `last_seq = seq` and `last_hash = anchor_hash`, clears `halted = false` and `sae_windows` for the new branch.
  - `SaeRateWindow::record_violation(&mut self, now_secs: u64) -> SaeDecision`:
    - If `self.count == 0` or `now_secs.saturating_sub(self.window_start_secs) >= SAE_WINDOW_SECS`: capture `flushed = self.suppressed_count`, reset `window_start_secs = now_secs`, `count = 1`, `suppressed_count = 0`, return `Allow { flushed_suppressed: flushed }`.
    - Else if `self.count < SAE_MAX_EVENTS_PER_WINDOW`: `self.count = self.count.saturating_add(1)`, return `Allow { flushed_suppressed: 0 }`.
    - Else: `self.suppressed_count = self.suppressed_count.saturating_add(1)`, return `Suppress { suppressed_count: self.suppressed_count }`.
- **Release & Safety Baseline (`Cargo.toml`, `src/lib.rs`):** `#![forbid(unsafe_code)]` at crate root; `[profile.release]` sets `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "unwind"`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Path-traversal branch name (`../etc`, `a/b`, `.hidden`, `> 64B`) | `validate_branch_name` before any I/O or alloc | Return `ArlogError::InvalidInput { field: "branch", .. }` | `O(n)` scan, 0 heap allocs |
| Oversized event (`> 65,536 B`) or proof snippet (`> 16,384 B`) | `validate_serialized_event_size` / `EventDetail::validate` | Return `PayloadLimitExceeded` / `InvalidInput` | Bounded by `MAX_EVENT_BYTES` |
| Illegal `StateUpdate` (`Completed` w/ `None`, or `InProgress` w/ `Some(evidence)`) | `EventDetail::validate` | Return `MissingVerificationProof` / `InvalidCompletionEvidence` | 0 allocs |
| Unsupported `schema_version != 1` or `seq == 0` | `Event::validate_envelope` / `Config::validate` | Return `UnsupportedSchemaVersion` / `InvalidInput` | 0 allocs |
| Malicious `HumanRequest` with `> 16` options or control-char ID | `EventDetail::validate` / `validate_identifier` | Return `InvalidInput` | Bounded by `MAX_HUMAN_OPTIONS` |
| Shell wrapper in `Config.allowlist` (`sh`, `bash`, `/bin/sh`) or timeout `> 3600s` | `Config::validate` | Return `InvalidInput { field: "allowlist", .. }` | Bounded by `MAX_ALLOWLIST_RULES` |
| Clock regression (`now_secs < window_start_secs`) or u64 overflow in SAE guard | `saturating_sub` / `saturating_add` in `SaeRateWindow` | Never panic; stays in active window safely | Constant `O(1)` |
| `src/core/` importing OS/IO or `adapters` | Compile-time module boundary + clippy/test check | Build/review fails | 0 runtime cost |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Event JSONL Round-Trip):** Serializing and deserializing every `EventDetail` variant (including `CompletionEvidence::Proof` and `CompletionEvidence::HumanWaiver`) preserves exact equality and produces `"type"` + `"payload"` tagged JSON with `schema_version == 1`.
2. **O2 (Branch Name Path-Traversal Rejection):** `validate_branch_name` accepts `"main"`, `"fix-retry_1.2"` and rejects `""`, `"../evil"`, `"a/b"`, `".dot"`, `"-dash"`, `"a\0b"`, and a 65-byte ASCII name with `ArlogError::InvalidInput`.
3. **O3 (StateUpdate Evidence Invariant):** `EventDetail::validate` accepts `Completed` with `Some(CompletionEvidence::Proof { seq: 10 })` or `Some(CompletionEvidence::HumanWaiver { decision_seq: 11 })`, rejects `Completed` with `None` (`MissingVerificationProof`), and rejects `InProgress` with `Some(_)` (`InvalidCompletionEvidence`).
4. **O4 (Bounds & Schema Enforcement):** `Event::validate_envelope` rejects `schema_version = 2` (`UnsupportedSchemaVersion`), `seq = 0`, `output_snippet` of `16_385` bytes, and `HumanRequest` with `17` options; `validate_serialized_event_size` accepts `65_536` bytes and rejects `65_537` bytes (`PayloadLimitExceeded`).
5. **O5 (Config Validation):** `Config::validate` rejects `allowlist` containing `"sh"`, `"/bin/bash"`, `"cmd"`, `timeout_secs = Some(3_601)`, `129` rules, or `65` custom redaction patterns.
6. **O6 (SAE Rate-Guard State Machine):** Calling `SaeRateWindow::record_violation` 10 times within `[t, t+59]` returns `Allow { flushed_suppressed: 0 }`; calls 11..13 return `Suppress { suppressed_count: 1..3 }`; call at `t+60` resets the window and returns `Allow { flushed_suppressed: 3 }`; a regressed clock (`now_secs < window_start_secs`) never panics and continues counting in the active window.
7. **O7 (Root & Fork State Initialization):** `SessionState::new_root` starts at `last_seq = 0`, `last_hash = "GENESIS"`, `anchor_hash = "GENESIS"`; `SessionState::from_fork` anchors `last_seq = fork_seq`, `last_hash = anchor_hash`, preserves tasks/gates/decisions, and resets `sae_windows` + `halted`.
8. **O8 (Hexagonal Purity & Zero-Unsafe Compile Check):** `src/core/` compiles with zero `std::fs`, `std::process`, `std::net`, or `crate::adapters` imports under `#![forbid(unsafe_code)]`, and mock structs implementing `LedgerStore` (with GAT `WriteTx<'a>`), `Clock`, `Redactor`, `Hasher`, `Projector`, and `ProofRunner` compile cleanly in unit tests.
