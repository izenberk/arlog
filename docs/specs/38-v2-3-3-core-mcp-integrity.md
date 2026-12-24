# JIT Spec 38 — `v2.3.3` Core & MCP Integrity Bugfixes

## 1. Metadata & Ownership Mode

- **Slice ID:** 38 (`v2.3.3`)
- **Status:** `LOCKED` (approved by user after `req-analyzer` + `jit-spec` Phase 1 mechanism sign-off)
- **Owner Mode:** `agent-delegated` (`src/`, `tests/`)
- **Linked Brief:** [`docs/briefs/38-v2-3-3-core-mcp-integrity.md`](../briefs/38-v2-3-3-core-mcp-integrity.md)
- **Target Files:**
  - `src/error.rs`
  - `src/core/ports/outbound.rs`
  - `src/core/services/diagnostics/audit.rs`
  - `src/core/services/query.rs`
  - `src/core/services/session.rs`
  - `src/adapters/outbound/filestore/recovery.rs`
  - `src/adapters/outbound/filestore/mod.rs`
  - `src/adapters/inbound/cli/workspace.rs`
  - `src/adapters/inbound/cli/handlers.rs`
  - `src/adapters/inbound/mcp/protocol.rs`
  - `src/adapters/inbound/mcp/server.rs`
  - `src/adapters/inbound/mcp/tools.rs`
  - `tests/v2_3_3_core_mcp_integrity.rs` (new integration test suite)

## 2. Scope & Explicit Non-Goals

- **In Scope:** Fix all 5 P0 core/MCP integrity bugs from Brief 38:
  1. `WorkspaceRuntime` applied-config digest tracking so `arlog policy seal` reloads `.arlog/config.json` in a long-lived MCP process.
  2. Strict torn-tail rejection in `arlog verify` / `arlog_verify_chain` and inline `CRITICAL` `CHAIN_INTEGRITY_FAILED` + `chain_verified = false` reporting in `arlog_get_audit_digest`.
  3. Atomic single-snapshot `(Vec<Event>, u64)` filtered tail query for `arlog tail --follow`.
  4. Non-terminal pending gate preservation in `plan_session_rollover_with_signer` (`arlog session new --carry-open`).
  5. Session-scoped `McpBranchState` tracking in `arlog mcp` with read-only auto-resync and fail-closed `SESSION_BRANCH_STALE` on mutating calls after external session rollover.
- **Explicit Non-Goals:** Slice 39 (`policy_seal.rs` `O_NOFOLLOW`/lock hardening, non-argv passphrases, docs/CI), new CLI subcommands, new MCP tools, new crates, storage/wire format changes, or changing routine `status`/`tail`/`get_state` tolerance for torn tails.

## 3. Public Contracts & Constants

No new crates or altered size caps; existing constants remain authoritative (`MAX_CONFIG_JSON_BYTES = 65_536`, `MAX_FORK_DEPTH = 64`, `MAX_RECENT_EVENTS_LIMIT = 1_000`, `MAX_FLAG_DETAIL_BYTES = 160`, `MIN..=MAX_AUDIT_DIGEST_MAX_CHARS = 512..=16_384`, `MAX_MCP_FRAME_BYTES = 262_144`, `MAX_TOOL_ERROR_MSG_BYTES = 1_024`, `MAX_MCP_REMEDIATION_BYTES = 512`).

1. **`src/error.rs` (`ArlogError`):**
   ```rust
   #[error(
       "active MCP branch `{branch}` from session `{old_session}` does not exist in rolled-over session `{new_session}` (default branch: `{default_branch}`)"
   )]
   SessionBranchStale {
       old_session: Box<str>,
       new_session: Box<str>,
       branch: Box<str>,
       default_branch: Box<str>,
   },
   ```
   *(Uses `Box<str>` to keep `ArlogError` compact within `clippy::result_large_err` bounds.)*
2. **`src/core/ports/outbound.rs` (`LedgerStore` additive defaults):**
   ```rust
   fn read_all_strict(&self, branch: &str) -> Result<Vec<Event>, ArlogError> {
       self.read_all(branch)
   }

   fn read_branch_for_audit_with_anomalies(
       &self,
       branch: &str,
   ) -> Result<(SessionState, Vec<Event>, Option<String>), ArlogError> {
       let (state, events) = self.read_branch_for_audit(branch)?;
       Ok((state, events, None))
   }

   fn active_session_and_branches(&self) -> Result<(String, String, Vec<String>), ArlogError> {
       let (session_id, default_branch) = self.active_session_and_branch()?;
       let branches = self.list_branches()?;
       Ok((session_id, default_branch, branches))
   }
   ```
3. **`src/core/services/diagnostics/audit.rs` (`AuditExtraContext`):**
   - Add `pub torn_tail_reason: Option<String>` (default `None`).
4. **`src/core/services/query.rs` (`QueryService`):**
   ```rust
   pub fn get_filtered_events_with_tip(
       &self,
       branch: &str,
       filter: &EventFilter,
       limit: usize,
       since_seq: Option<u64>,
   ) -> Result<(Vec<Event>, u64), ArlogError>
   ```
   - Existing `get_filtered_events` delegates to `get_filtered_events_with_tip(...).map(|(events, _)| events)`.
   - `QueryPort::verify_chain` calls `self.store.read_all_strict(branch)?` before `verify_event_chain`.
   - `get_audit_digest*` methods call `self.store.read_branch_for_audit_with_anomalies(branch)?` and merge `torn_tail_reason` into `AuditExtraContext` (when caller left it `None`).
5. **`src/adapters/inbound/mcp/protocol.rs`:**
   - Add `McpToolErrorCode::SessionBranchStale` (`"SESSION_BRANCH_STALE"`).
   - Map `ArlogError::SessionBranchStale` in `McpToolErrorCode::from_arlog_error` and `remediation_for_error`.
6. **`src/adapters/inbound/mcp/tools.rs` / `server.rs`:**
   ```rust
   pub struct McpBranchState {
       pub session_id: String,
       pub active_branch: String,
   }
   ```

## 4. Data Layout / Execution Mechanics

### 4.1 Post-Seal MCP Config Reload (`workspace.rs`)
- Replace `config_digest: [u8; 32]` with `applied_config_digest: Option<[u8; 32]>`.
- `open_with_tz_override`:
  - `seal_status.is_tampered_or_invalid()` or `Err(_) if has_seal` -> `(Config::default(), None, seal_status)`.
  - Valid sealed/unsealed config -> `(parsed, Some(digest), seal_status)`.
- `reload_config_if_changed`:
  - Re-verify seal first; if `is_tampered_or_invalid()`, return `Ok(false)` without mutating `applied_config_digest`.
  - Short-circuit ONLY when `Some(digest) == self.applied_config_digest && current_machines_digest == self.machines_digest`.
  - Parse, validate, and rebuild all runtime services before setting `self.applied_config_digest = Some(digest)` and `self.machines_digest = current_machines_digest`.

### 4.2 Torn-Tail Detection (`recovery.rs`, `filestore/mod.rs`, `audit.rs`)
- In `recovery.rs`, extend `read_full_chain_with_mode` to return `Result<(Vec<Event>, Option<String>), ArlogError>` capturing the first `TornTailInfo` seen on the target branch or any ancestor branch in the fork stack as a bounded relative description (`"unrecovered torn tail on branch `<branch>` in `<filename>` (<tail_len_bytes> trailing bytes at offset <valid_prefix_bytes>)"`; never leaks absolute host paths).
- Add `read_full_chain_strict`: if `torn_tail_reason` is `Some(reason)`, return `Err(ArlogError::CorruptLedger { branch: target_branch.to_owned(), seq: events.last().map(|e| e.seq.saturating_add(1)), reason })`.
- Add `read_branch_for_audit_diagnosis_with_anomalies`: returns `(state, events, torn_tail_reason)` with `verify_hashes = false`.
- `FileStore::read_all_strict` invokes `read_full_chain_strict`; `FileStore::read_branch_for_audit_with_anomalies` invokes `read_branch_for_audit_diagnosis_with_anomalies`; existing `read_all`, `read_recent`, `load_state`, `read_branch_for_audit` keep prior behavior.
- In `build_audit_digest_with_extra_context`:
  - Evaluate `verify_event_chain` first; if `extra.torn_tail_reason` is `Some(tt)`:
    - Force `chain_verified = false`, `integrity_ok = false`.
    - If `chain_error` is `None`, set `chain_error = truncate_utf8_summary(tt, MAX_FLAG_DETAIL_BYTES)`; if `chain_error` is already `Some`, preserve it and append a second `ChainIntegrityFailed` flag (or include `tt` in `ChainIntegrityFailed`) so the torn tail is always explicitly surfaced in `risk_flags`.

### 4.3 Atomic Filtered `tail --follow` (`query.rs`, `cli/handlers.rs`)
- `QueryService::get_filtered_events_with_tip` validates `branch`, `limit` (`1..=1000`), and `filter`, reads `let events = self.store.read_all(branch)?;` once under a single lock, sets `scanned_tip_seq = events.last().map_or(0, |e| e.seq)`, then applies either unfiltered tail slicing (`ev.seq > since_seq`, last `limit`) or `filter_recent_events(&events, filter, limit, since_seq)?`.
- `handle_tail` sets `last_seen_seq = args.since_seq.unwrap_or(0).max(scanned_tip_seq)` and deletes the separate `rt.query.get_state(&branch)` lookup.

### 4.4 Non-Terminal Gate Carry on Rollover (`session.rs`)
- In `plan_session_rollover_with_signer`, filter `source_state.pending_gates.values()` with:
  `carried_task_names.contains(g.task.as_str()) || !source_state.tasks.contains_key(g.task.as_str())`
- Retains deterministic sort by `(requested_seq, request_id)` and increments `carried_gates`.

### 4.5 MCP Session-Rollover Branch State (`mcp/server.rs`, `mcp/tools.rs`)
- State transition on every `dispatch_tool_call` for known tools (after `read_only`, `ensure_policy_seal_valid`, and `args_val.is_object()` checks):
  - Determine `is_branch_omitted = matches!(args_val.get("branch"), None | Some(Value::Null))`.
  - Read `(cur_session, default_branch, branches) = rt.store.active_session_and_branches()?` under a single shared lock.
  - Resolve without mutating `branch_state` up front; commit any session/branch resync ONLY when the dispatched tool returns `ToolDispatchOutcome::Ok(_)` (never on `ProtocolError` or `ToolError`).
  - Transition table:
    - `cur_session == state.session_id` -> proceed unchanged.
    - `cur_session != state.session_id` && `!is_branch_omitted` -> proceed against explicit `branch` (no auto-redirect; `arlog_get_branch_state(switch: true)` updates both `active_branch` and `session_id = cur_session` on success).
    - `cur_session != state.session_id` && `is_branch_omitted` && `state.active_branch` in `list_branches()` -> `state.session_id = cur_session`, proceed.
    - `cur_session != state.session_id` && `is_branch_omitted` && `state.active_branch` absent && `!is_mutating_tool(tool_name)` -> `state.session_id = cur_session; state.active_branch = default_branch`, proceed.
    - `cur_session != state.session_id` && `is_branch_omitted` && `state.active_branch` absent && `is_mutating_tool(tool_name)` -> return `ToolDispatchOutcome::ToolError(ArlogError::SessionBranchStale { old_session, new_session, branch, default_branch })`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| MCP starts with mismatched seal; human runs `policy seal` without editing `config.json` | `Some(digest) != applied_config_digest` (`None`) | Reload parses & applies sealed config on next MCP call | 1 bounded `<= 64 KiB` read |
| Human seals syntactically invalid or schema-invalid `config.json` | `serde_json::from_slice` / `Config::validate` | Fail closed with error; keep `applied_config_digest` unchanged | 1 bounded `<= 64 KiB` read |
| Truncated/corrupt bytes appended at EOF of active or ancestor branch segment | `LocalBranchScan.torn_tail.is_some()` in `read_full_chain_with_mode` | `verify` / `arlog_verify_chain` returns `CorruptLedger`; `audit` returns `chain_verified = false`, `integrity_ok = false`, `CRITICAL` `CHAIN_INTEGRITY_FAILED` | Existing segment/line cap (`MAX_LINE_READ_BYTES`) |
| Concurrent event appended between filtered `tail` initial read and follow loop | Single-lock `get_filtered_events_with_tip` returns exact `scanned_tip_seq` | Next follow poll (`since_seq = scanned_tip_seq`) receives the concurrent event without skipping | 1 branch read (`read_all`) |
| Pre-task non-blocking `Clarify`/`Choice` gate during `session new --carry-open` | `!source_state.tasks.contains_key(g.task)` | Gate carried deterministically; gates for `COMPLETED`/`CANCELLED` tasks dropped | Existing `MAX_EVENT_BYTES` per carried gate |
| External `session new` while MCP is on forked branch `exp-1`; agent sends blind mutation vs. read | `cur_session != state.session_id` & `exp-1` absent | Mutating omitted-branch returns `SESSION_BRANCH_STALE`; read-only omitted-branch resyncs to `main`; explicit `branch: "exp-1"` returns `BRANCH_NOT_FOUND` | 1 lock-brief `HEAD` + `list_branches` read |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Startup Mismatch -> Seal -> Reload):** Open `WorkspaceRuntime` on a workspace with mismatched policy seal -> `ensure_policy_seal_valid()` fails and allowlist is default/empty. Seal `.arlog/config.json` externally without changing file bytes -> `reload_config_if_changed()` returns `Ok(true)`, `ensure_policy_seal_valid()` succeeds, and the configured allowlist/suites/redactor are active.
2. **O2 (Mid-Session Tamper -> Seal & Invalid Sealed JSON):** Valid startup -> edit `config.json` (mismatch -> `reload` returns `Ok(false)` and keeps prior trusted runtime) -> seal edited bytes -> `reload` returns `Ok(true)` and applies new config. Sealing malformed JSON returns `Err(ArlogError::Serialization)` without panicking or mutating `applied_config_digest`.
3. **O3 (Torn Tail Fails `verify` on Target & Ancestor Branch):** Append partial garbage line to EOF of `main` -> `arlog verify` / `QueryService::verify_chain("main")` returns `Err(ArlogError::CorruptLedger)` (never `VERIFIED`). Fork `child` from `main`, corrupt EOF of `main` -> `verify_chain("child")` also returns `Err(ArlogError::CorruptLedger)`.
4. **O4 (Torn Tail Flagged in `audit` Without Blinding):** With torn tail on `main` (or parent of `child`), `arlog_get_audit_digest` succeeds with `chain_verified == false`, `integrity_ok == false`, `chain_error.is_some()`, and a `CRITICAL` `CHAIN_INTEGRITY_FAILED` flag mentioning `"torn tail"` without leaking absolute host paths.
5. **O5 (Atomic Filtered `tail` Snapshot Cursor):** On a branch with 3 events where only seq 1 matches a filter (and when 0 events match), `get_filtered_events_with_tip` returns `(matched, 3)`. Appending seq 4 afterwards and polling `since_seq = Some(3)` delivers seq 4 without skipping or duplicating prior events.
6. **O6 (Rollover Preserves Pre-Task Non-Blocking Gates, Drops Closed-Task Gates):** Source session has: (a) open task `t-open` with gate `g-open`, (b) pre-task non-blocking `Clarify` gate `g-pre` for task `t-unstarted` (no `TaskRecord`), (c) `COMPLETED` task `t-done` with stale pending gate `g-done`, (d) non-blocking `INFORM` event. `plan_session_rollover_with_signer(..., carry_open: true)` carries `g-open` and `g-pre`, drops `g-done`, and does not create a gate for `INFORM`.
7. **O7 (MCP Session Rollover Read Resync vs. Mutate Fail-Closed):** Long-lived MCP switched to fork `exp-1`; human runs `arlog session new` externally:
   - Mutating call (`arlog_append_event`) omitting `branch` returns `isError: true` with `code == "SESSION_BRANCH_STALE"` and non-empty `remediation`.
   - Explicit `branch: "exp-1"` returns `BRANCH_NOT_FOUND`.
   - Read-only call (`arlog_get_state` omitting `branch`) succeeds on the new session's `main` and resyncs MCP state so subsequent omitted-branch `arlog_append_event` succeeds on `main`.
   - If MCP was already on `main` before rollover, omitted-branch `arlog_append_event` succeeds seamlessly on the new session's `main`.
   - Explicit `arlog_get_branch_state(branch: "main", switch: true)` after rollover resyncs both `active_branch` and `session_id`.
