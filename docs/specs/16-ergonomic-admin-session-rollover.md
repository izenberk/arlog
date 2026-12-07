# Technical Spec: 16 — Ergonomic Admin, Session Rollover & Built-In Onboarding

## 1. Metadata & Ownership Mode

- **Status:** `LOCKED` (human operator approved all brief trade-offs and authorized full-auto execution)
- **Slice:** `16-ergonomic-admin-session-rollover`
- **Owner Mode:** `agent-delegated`
- **Linked Requirements Brief:** `docs/briefs/16-ergonomic-admin-session-rollover.md`
- **Target Paths:**
  - `skills/arlog-ops/SKILL.md` (new canonical in-repo skill, embedded via `include_str!`)
  - `src/core/domain/{bounds.rs,event.rs,state.rs,presets.rs,mod.rs}`
  - `src/core/services/{command.rs,query.rs,session.rs,mod.rs}`
  - `src/adapters/outbound/{hasher.rs,filestore/mod.rs,filestore/recovery.rs,projector/mod.rs,projector/handoff.rs,projector/dashboard.rs,projector/markdown.rs}`
  - `src/adapters/inbound/cli/{args.rs,mod.rs,handlers.rs,allowlist.rs,skill.rs}`
  - `src/adapters/inbound/mcp/{mod.rs,protocol.rs,server.rs,tools.rs}`
  - `tests/ergonomic_admin_rollover.rs` (new integration test suite)

---

## 2. Scope & Explicit Non-Goals

**In Scope:**
1. Additive optional `model_id` on `Event` (validated, cryptographically bound into `Blake3Hasher` only when `Some`, rendered in handoff/tail/report) and `parent_session` on `BranchMeta` & `SessionState` (preserved across forks/unhalt/replay, rendered in handoff/dashboard/report).
2. Tier-2 `arlog allowlist add|list|remove` with exclusive-lock read-modify-validate-write over `.arlog/config.json`.
3. Opt-in `arlog init --preset <rust|node|go|python>` (narrow allowlist + starter `proof_suites.default`); plain `arlog init` remains empty allowlist with read-only manifest hint.
4. Tier-2 `arlog session new [--carry-open]` creating a fresh `YYYY-MM-DD-NNN` session from `GENESIS` with atomic `.arlog/HEAD` swap and pure-core event-seeded carryover.
5. MCP actor/model provenance defaults (`arlog mcp --default-actor`, `ARLOG_ACTOR`, `arlog mcp --model-id`, `ARLOG_MODEL_ID`, plus optional per-call `model_id` on mutating MCP tools) without affecting Tier-2 CLI commands.
6. Bundled `skills/arlog-ops/SKILL.md` (`arlog skill print|install`) with strict overwrite/symlink guards, plus concise `<= 2,048 B` `instructions` in MCP `initialize`.

**Explicit Non-Goals:**
- `arlog tail` filters, `arlog stats`, `arlog mcp --read-only`, `arlog_get_audit_digest`, `arlog_get_proof_detail` (Slice 17).
- Adding crates to `Cargo.toml` (zero new dependencies).
- Breaking any v1 `Event` hash, legacy `state.json`/`meta.json` deserialization, or `CommandPort` trait signature.

---

## 3. Public Contracts & Constants

### 3.1 Compile-Time Bounds (`src/core/domain/bounds.rs`, `src/adapters/inbound/...`)
- `MAX_SESSIONS_PER_UTC_DAY: u16 = 999` (`001..=999`)
- `MAX_ID_BYTES: usize = 128` (reused for `actor` and `model_id`)
- `MAX_EMBEDDED_SKILL_BYTES: usize = 32_768` (`32 KiB`)
- `MAX_MCP_INSTRUCTIONS_BYTES: usize = 2_048` (`2 KiB`)

### 3.2 Domain Types (`src/core/domain/`)
- `Event` (`event.rs`): add optional field:
  ```rust
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub model_id: Option<String>,
  ```
  `Event::validate_envelope()` validates `model_id` when `Some`: `validate_identifier("model_id", m)?` and rejects `m == VERIFIER_ACTOR` (`InvalidInput { field: "model_id", ... }`).
- `BranchMeta` & `SessionState` (`state.rs`): add optional field:
  ```rust
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub parent_session: Option<String>,
  ```
  Add `SessionState::new_session_root(session_id, branch, parent_session: Option<String>) -> Self`. Preserve `parent_session` in `SessionState::from_fork` and `prepare_unhalt_state`.
- `InitPreset` (`presets.rs` — pure domain, zero I/O):
  ```rust
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum InitPreset { Rust, Node, Go, Python }
  pub fn build_preset_config(preset: InitPreset) -> Config
  ```
  Each preset returns a `Config` passing `Config::validate()` with narrow allowlist prefixes and one `proof_suites["default"]` suite:
  - `Rust`: `cargo` (`fmt`, `clippy`, `test`, `check`, timeout `300s`); suite `default`: `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-targets`.
  - `Node`: `npm` (`test`, `run`, `300s`), `npx` (`tsc`, `vitest`, `jest`, `eslint`, `300s`); suite `default`: `npm test`.
  - `Go`: `go` (`test`, `vet`, `build`, `300s`); suite `default`: `go vet ./...`, `go test ./...`.
  - `Python`: `pytest` (`-q`, `-k`, `tests`, `300s`), `ruff` (`check`, `format`, `120s`); suite `default`: `pytest -q`.

### 3.3 Core Services (`src/core/services/`)
- `CommandService` (`command.rs`): preserve all existing `CommandPort` methods (delegating with `model_id: None`) and add inherent methods:
  - `append_event_with_model(&self, branch: &str, actor: &str, model_id: Option<&str>, caller_tier: AuthorityTier, payload: EventDetail) -> Result<Event, ArlogError>`
  - `request_human_with_model(&self, branch: &str, actor: &str, model_id: Option<&str>, req: HumanRequestInput) -> Result<Event, ArlogError>`
  - `record_human_decision_with_model(&self, branch: &str, actor: &str, model_id: Option<&str>, dec: HumanDecisionInput) -> Result<Event, ArlogError>`
  Validate `model_id` (if `Some`) before acquiring lock.
- Pure Rollover Planner (`session.rs` — zero I/O):
  ```rust
  pub struct RolloverPlan {
      pub initial_state: SessionState,
      pub final_state: SessionState,
      pub events: Vec<(Event, Vec<u8>)>,
      pub carried_tasks: usize,
      pub carried_gates: usize,
      pub carried_decisions: usize,
      pub carried_goal: bool,
  }
  pub fn plan_session_rollover<C: Clock, H: Hasher>(
      source_state: &SessionState,
      source_events: &[Event],
      new_session_id: &str,
      carry_open: bool,
      actor: &str,
      clock: &C,
      hasher: &H,
  ) -> Result<RolloverPlan, ArlogError>
  ```
- `QueryService::replay_at`: populate `parent_session` from current branch state when `session_id` matches.

### 3.4 Outbound Storage & Hashing (`src/adapters/outbound/`)
- `Blake3Hasher::compute_digest` (`hasher.rs`): after `feed_len_prefixed(&mut hasher, &detail_bytes)`, ONLY when `let Some(model_id) = &event.model_id`, feed `b"model_id\0"` followed by `feed_len_prefixed(&mut hasher, model_id.as_bytes())`. Zero bytes added when `model_id` is `None`.
- `FileStore` (`filestore/mod.rs`):
  - `init_with_config(&self, config: &Config) -> Result<(), ArlogError>` (validates `config` before directory creation; `LedgerStore::init` delegates with `Config::default()`).
  - `update_config<F, R>(&self, f: F) -> Result<R, ArlogError>` where `F: FnOnce(&mut Config) -> Result<R, ArlogError>`: acquires exclusive `.arlog/lock`, reads `config.json`, runs `f(&mut config)`, validates `config.validate()?`, writes atomically via `atomic_write_json`.
  - `rollover_session(&self, source_branch: &str, carry_open: bool, actor: &str) -> Result<SessionRolloverResult, ArlogError>`: holds exclusive `.arlog/lock` across source verification, next `YYYY-MM-DD-NNN` session ID allocation (scanning `.arlog/sessions/` + current `HEAD`), pure `plan_session_rollover`, creating new session/branch directory + writing `meta.json`/`state.json`/`events.jsonl` + fsync, and atomic `.arlog/HEAD` swap. Cleans up new session dir on any failure prior to `HEAD` swap.

### 3.5 CLI & MCP Surface (`src/adapters/inbound/`)
- `arlog init [--no-mcp-json] [--mcp-bin <BIN>] [--preset <rust|node|go|python>]`
- `arlog allowlist list [--json]`
- `arlog allowlist add <PROGRAM> [--prefix <P>]... [--allow-any-args] [--timeout <SECS>] [--replace]`
- `arlog allowlist remove <PROGRAM>`
- `arlog session new [--carry-open] [--actor <ACTOR>]` (uses `--branch` as source branch if given, else active default branch; rejects `--tz`? No, `--tz` is harmless or ignored on write commands like `fork`/`goal`).
- `arlog mcp [--default-actor <NAME>] [--model-id <NAME>]`
- `arlog skill print`
- `arlog skill install (--dir <PATH> | --project | --claude | --codex | --gemini) [--force]`
- MCP `initialize` response includes `"instructions": MCP_INITIALIZE_INSTRUCTIONS` (`<= 2,048 B`).
- MCP `arlog_append_event`, `arlog_request_human`, `arlog_record_decision` accept optional `"model_id"` string in schema & args.

---

## 4. Data Layout & Execution Mechanics

1. **Carryover Event Order (`plan_session_rollover` when `carry_open == true`):**
   - Reject immediately if `source_state.halted` (`BranchHalted`).
   - All carryover events target `branch = DEFAULT_BRANCH` (`"main"`), starting at `seq = 1`, `prev_hash = "GENESIS"`, signed with `hasher`, validated (`validate_envelope` + `serialized.len() <= MAX_EVENT_BYTES`).
   - Exact deterministic emission order:
     1. `Intent` if `source_state.current_goal` is `Some(goal)` (`cleared: false`).
     2. `HumanDecision` for each decision in `source_state.decisions` (ascending `seq`) where `authority_tier == HumanCli && superseded_by.is_none() && !is_proof_waiver`. Look up original decision/rationale from `source_events` (fallback to `summary` / `"Carried over Tier-2 decision"`), prefix rationale with `[carried from <parent_session>#<orig_seq>] `, set `request_id: None`, `session_id: new_session_id`, `supersedes_seq: None`, `is_proof_waiver: false`. Clamp rationale if needed so serialized event stays `<= MAX_EVENT_BYTES`.
     3. `StateUpdate` for each `(task, rec)` in `source_state.tasks` (sorted `BTreeMap` order) where `status` is `Pending | InProgress | Blocked | Failed`, with `evidence: None`, `note: Some("Carried over from session <parent_session>")`, `artifacts: Vec::new()`.
     4. `HumanRequest` for each gate in `source_state.pending_gates` (sorted by `(requested_seq, request_id)`) targeting a carried open task, preserving `request_id`, `task`, `intent`, `question`, `options`, `blocking`.
2. **Session ID Allocation:**
   - Prefix `YYYY-MM-DD` from `clock.utc_rfc3339()[..10]`.
   - Scan `.arlog/sessions/` entries matching `"{date}-NNN"` (where `NNN` is 3 ASCII digits `001..=999`); also inspect `head.session_id`.
   - `next = max_found + 1`; if `next > 999`, fail closed (`InvalidInput { field: "session_id", ... }`).
3. **MCP Actor & Model Precedence (`McpServerConfig`):**
   - Startup resolution before entering stdio loop:
     - `configured_actor`: `--default-actor` > `ARLOG_ACTOR` env var > `None` (deferred to `initialize.clientInfo.name` > `"agent-mcp"`).
     - `configured_model`: `--model-id` > `ARLOG_MODEL_ID` env var > `None`.
     - If `--default-actor`, `ARLOG_ACTOR`, `--model-id`, or `ARLOG_MODEL_ID` is present, trim-check: must equal itself trimmed? Better: reject empty/whitespace-only, `> 128 B`, control chars, or `VERIFIER_ACTOR` immediately with `EXIT_USAGE` (stderr only, zero stdout).
   - Per-call resolution on mutating MCP tools:
     - `actor`: explicit tool `actor` > `configured_actor` > sanitized `clientInfo.name` > `"agent-mcp"`.
     - `model_id`: explicit tool `model_id` > `configured_model` > `None`.
   - `ARLOG_ACTOR` is NEVER read by Tier-2 CLI commands (`decide`, `approve`, `revoke`, `unhalt`).
4. **Skill Install Atomic & Symlink-Safe Write (`src/adapters/inbound/cli/skill.rs`):**
   - Resolve target dir `<base>/arlog-ops` and file `<base>/arlog-ops/SKILL.md`.
   - Before writing: if `<base>/arlog-ops` exists, `symlink_metadata` MUST be a real directory (not symlink). If `SKILL.md` exists, `symlink_metadata` MUST be a regular file (never symlink/FIFO, even with `--force`); fail closed if regular file exists and `!force`.
   - Create `<base>/arlog-ops` (`create_dir_all`), re-verify `symlink_metadata(&skill_dir).file_type().is_dir()`, write via `atomic_write_bytes`.
5. **Projector Updates:**
   - `handoff.rs`: emit `parent_session: "<id>"` under header when `Some`; emit `model_id: "<id>"` on `delta_events` items when `Some`. Total output remains strictly `<= 16,384 B`.
   - `dashboard.rs` & `markdown.rs`: render `Parent` / `Parent Session` when `Some`; render `model_id` on events in `markdown.rs` and `format_event_line` (`arlog tail`) when `Some`.

---

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| `arlog session new` on halted branch | `source_state.halted` check under `LOCK_EX` | Fail closed with `BranchHalted` (exit `3`); `HEAD` untouched | 0 disk writes |
| `arlog session new` on corrupt source chain | `read_full_chain` / `read_branch_overlay` under `LOCK_EX` | Fail closed with `CorruptLedger`/`HashChainMismatch` (exit `3`) | 0 disk writes |
| 999 sessions already exist on UTC date | Directory scan + `next > 999` check | Fail closed with `InvalidInput` (exit `2`); `HEAD` untouched | `O(sessions)` dir scan |
| Rollover fails mid-write before `HEAD` swap | Closure error handler in `FileStore::rollover_session` | Remove newly created session dir; leave old `HEAD` intact | Bounded by single session |
| `arlog allowlist add <prog>` with no `--prefix` and no `--allow-any-args` | CLI validation | Fail closed with `InvalidInput` (exit `2`) | 0 disk writes |
| `arlog allowlist add` duplicate program without `--replace` | `update_config` check under `LOCK_EX` | Fail closed with `InvalidInput` (exit `2`); config untouched | 0 disk writes |
| `arlog allowlist add sh --prefix -c` (shell wrapper) | `Config::validate()` under `LOCK_EX` | Reject via `FORBIDDEN_SHELL_WRAPPERS` (exit `2`) | 0 disk writes |
| Tampering/stripping `model_id` on an event in `events.jsonl` | `Blake3Hasher::verify_event_hash` | Fail `verify` with `HashChainMismatch` (exit `3`) | Linear scan |
| Invalid `ARLOG_ACTOR` / `--default-actor` / `ARLOG_MODEL_ID` / `--model-id` (empty, `>128 B`, control char, `arlog-verifier`) | Startup validation in `arlog mcp` | Fail fast with exit `2`, message to `stderr` only, `0 B` to `stdout` | `<= 128 B` |
| `arlog skill install` over existing file without `--force` | `symlink_metadata(&target)` | Fail closed with actionable error (exit `1`); existing file untouched | 0 disk writes |
| `arlog skill install` through symlinked `arlog-ops` dir or `SKILL.md` (even with `--force`) | `symlink_metadata` on dir and file | Fail closed with `InvalidInput` (exit `2`); symlink target untouched | 0 disk writes |
| Legacy v1 event without `model_id` or legacy `state.json`/`meta.json` without `parent_session` | `#[serde(default)]` + conditional hash update | Byte-identical v1 BLAKE3 hash & clean deserialization | 0 overhead |

---

## 6. Falsifiable Acceptance Oracles

1. **O1 (Allowlist CRUD & Concurrency Safety):** `arlog allowlist add cargo --prefix test --prefix clippy --timeout 120` persists atomically; `list` and `list --json` show the rule; duplicate `add` without `--replace` exits `2`; `add --replace` updates rule; `add cargo` without `--prefix` or `--allow-any-args` exits `2`; `add cargo --allow-any-args` succeeds with empty prefixes; `add bash --prefix -c` exits `2`; `remove cargo` removes rule; second `remove` exits `2`.
2. **O2 (`init --preset` vs. Plain `init`):** `arlog init --preset rust` (and `node`, `go`, `python`) creates valid `.arlog/config.json` with expected allowlist + `proof_suites.default`; plain `arlog init` in a dir with `Cargo.toml` keeps `allowlist: []`, `proof_suites: {}`, and prints a read-only hint line.
3. **O3 (Clean Session Rollover):** `arlog session new` creates `YYYY-MM-DD-002`, sets `parent_session` to `001` in `meta.json`/`state.json`/handoff/dashboard/report, starts at `seq: 0` with empty tasks/goal, preserves old session dir untouched, and passes `arlog verify`.
4. **O4 (Event-Seeded `--carry-open` Rollover):** Source session has `goal`, `PENDING`/`IN_PROGRESS`/`BLOCKED` (with blocking gate)/`FAILED`/`COMPLETED`/`CANCELLED` tasks, a Tier-1 decision, a Tier-2 decision, a superseded Tier-2 decision, and a Tier-2 proof waiver. `arlog session new --carry-open` carries ONLY `goal`, the 4 open tasks (with `proofs == 0`, no prior git binding), the blocking gate (keeping `BLOCKED` task uncompletable without approval), and the active non-waiver Tier-2 decision. `arlog verify` and `arlog replay --at 1` pass cleanly from `GENESIS`.
5. **O5 (Rollover Halt & Exhaustion Safety):** `arlog session new` on a halted branch exits `3` and leaves `HEAD` unchanged; pre-populating `YYYY-MM-DD-999` causes `arlog session new` to fail closed without mutating `HEAD`.
6. **O6 (Actor & `model_id` Precedence + Isolation):** MCP resolves `actor` in strict order `per-call > --default-actor > ARLOG_ACTOR > clientInfo.name > agent-mcp`, resolves `model_id` in strict order `per-call > --model-id > ARLOG_MODEL_ID > None`, fails fast on invalid/verifier-impersonation explicit flags/env with zero stdout bytes, and `ARLOG_ACTOR` does NOT affect `arlog decide` (defaults to `dev`).
7. **O7 (`model_id` Cryptographic Binding & v1 Compatibility):** Legacy v1 event JSON without `model_id` computes the exact historical BLAKE3 hash; new event with `model_id: Some("gemini-pro")` verifies cleanly, appears in `handoff`, `tail`, and `report`, and modifying or removing `model_id` in `events.jsonl` causes `arlog verify` to fail with `HashChainMismatch`.
8. **O8 (Bundled Skill & Symlink/Overwrite Safety):** `arlog skill print` outputs embedded `skills/arlog-ops/SKILL.md` (`<= 32 KiB`); `arlog skill install --dir <tmp>` creates `<tmp>/arlog-ops/SKILL.md`; repeat without `--force` fails closed; repeat with `--force` succeeds; symlink at `arlog-ops` or `SKILL.md` fails closed even with `--force`; `--project`, `--claude`, `--codex`, `--gemini` resolve expected paths.
9. **O9 (MCP `initialize` Instructions):** MCP `initialize` response includes `result.instructions` as non-empty UTF-8 `<= 2,048 B` mentioning `arlog_get_state`, `arlog_verify_chain`, Tier-1/Tier-2 boundary, OS-verified proofs, stale-proof guard, and `arlog skill print`; `stdout` remains strict NDJSON JSON-RPC frames.
10. **O10 (Repository Quality Gates):** `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` passes with 0 warnings; `src/core/` has zero forbidden imports (`crate::adapters`, `std::fs`, `std::process`, `std::net`), `#![forbid(unsafe_code)]`, and `Cargo.toml` unchanged.
