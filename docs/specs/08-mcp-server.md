# Spec 08: Lightweight Stdio MCP Server & Multi-Process Concurrency

## 1. Metadata & Ownership Mode

- **Status:** `LOCKED` (human-approved from `docs/briefs/08-mcp-server.md`)
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/08-mcp-server.md`
- **Target Paths:**
  - MCP inbound adapter: `src/adapters/inbound/mod.rs`, `src/adapters/inbound/mcp/{mod.rs, protocol.rs, tools.rs, server.rs}`
  - CLI & DI wiring: `src/adapters/inbound/cli/{mod.rs, args.rs, handlers.rs, workspace.rs}`, `src/main.rs`
  - Tests: `tests/mcp_server.rs` (acceptance oracles + multi-process CLI+MCP torture test) and update `o7` in `tests/cli_adapter.rs` (replace Slice 07 placeholder assertion with live `arlog mcp` EOF/uninitialized stdout-purity check)
- **Cargo & Core Impact:** Zero new crates (`Cargo.toml` unchanged); zero edits to `src/core/`.

## 2. Scope & Explicit Non-Goals

- **In Scope:** Synchronous single-threaded NDJSON JSON-RPC 2.0 MCP stdio server (`arlog mcp`) exposing all 8 standard tools (`arlog_get_state`, `arlog_get_recent_events`, `arlog_append_event`, `arlog_run_proof`, `arlog_request_human`, `arlog_record_decision`, `arlog_verify_chain`, `arlog_get_branch_state`); bounded `256 KiB` frame reader with RAM zeroization; `blake3`-fingerprinted live `.arlog/config.json` reload; per-process in-memory branch context; strict Tier 1 (`AgentRecorded`) enforcement; real-binary multi-process CLI+MCP concurrency torture test.
- **Explicit Non-Goals:** Async runtimes (`tokio`), multi-threaded intra-process request execution, LSP `Content-Length` framing, JSON-RPC batch arrays, MCP `resources`/`prompts`/`sampling`/`roots`/subscriptions, HTTP/SSE transport, `since_id` ULID cursor, CLI-only Tier 2 commands (`init`, `goal`, `fork`, Tier 2 `decide`/`approve`/`revoke`, `unhalt`), or mutating `.arlog/HEAD`.

## 3. Public Contracts & Constants

### 3.1 Bounds & Protocol Constants (`src/adapters/inbound/mcp/mod.rs`)

```rust
pub const MAX_MCP_FRAME_BYTES: usize = 262_144;       // 256 KiB hard per-line cap
pub const INITIAL_FRAME_BUF_CAPACITY: usize = 8_192;  // 8 KiB reusable line buffer
pub const DEFAULT_MCP_ACTOR: &str = "agent-mcp";
pub const DEFAULT_MCP_HANDOFF_TAIL: usize = 10;
pub const DEFAULT_MCP_RECENT_LIMIT: usize = 20;
pub const MAX_PROOF_ARGS: usize = 64;
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2025-03-26", "2024-11-05"];
pub const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

// JSON-RPC 2.0 protocol error codes
pub const ERR_PARSE: i32 = -32700;
pub const ERR_INVALID_REQUEST: i32 = -32600;
pub const ERR_METHOD_NOT_FOUND: i32 = -32601;
pub const ERR_INVALID_PARAMS: i32 = -32602;
pub const ERR_INTERNAL: i32 = -32603;
pub const ERR_NOT_INITIALIZED: i32 = -32002;
```

### 3.2 Entrypoints & Runtime Hot-Reload (`mcp/mod.rs`, `cli/mod.rs`, `cli/workspace.rs`)

```rust
pub fn serve_mcp<R, WOut, WErr>(
    workspace_root: PathBuf,
    initial_branch: Option<&str>,
    stdin: R,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8
where
    R: BufRead,
    WOut: Write,
    WErr: Write;

pub fn run_cli_with_stdin<I, T, RIn, WOut, WErr>(
    args_iter: I,
    cwd: &Path,
    stdin: RIn,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
    RIn: BufRead,
    WOut: Write,
    WErr: Write;
```

- `run_cli` stays unchanged in signature and delegates to `run_cli_with_stdin(..., io::empty(), ...)`. `src/main.rs` locks `io::stdin()`, `io::stdout()`, and `io::stderr()` and calls `run_cli_with_stdin`.
- `WorkspaceRuntime` gains `config_digest: [u8; 32]` (initialized in `open`) and `pub fn reload_config_if_changed(&mut self) -> Result<bool, ArlogError>` which reads `.arlog/config.json` bounded to `MAX_CONFIG_JSON_BYTES` (`65,536` bytes), hashes raw bytes with `blake3`, and on digest mismatch parses + validates `Config` and rebuilds `RegexRedactor`, `OsProofVerifier`, and `CommandService`. Any I/O, size, parse, or validation error fails closed immediately (never falls back to stale config).

### 3.3 Typed Protocol & Tool Contracts (`protocol.rs`, `tools.rs`)

- **`JsonRpcId`:** `enum JsonRpcId { Number(i64), String(String) }` (serde `untagged`). Missing `"id"` denotes a notification; `"id": null`, bool, float, array, or object on a request is rejected with `ERR_INVALID_REQUEST` (responding with `id: null`).
- **`McpToolErrorCode`:** Exhaustive enum mapping every `ArlogError` variant (`ALREADY_INITIALIZED`, `NOT_INITIALIZED`, `INVALID_INPUT`, `PAYLOAD_LIMIT_EXCEEDED`, `UNSUPPORTED_SCHEMA_VERSION`, `BRANCH_NOT_FOUND`, `BRANCH_ALREADY_EXISTS`, `BRANCH_HALTED`, `EVENT_NOT_FOUND`, `MISSING_VERIFICATION_PROOF`, `INVALID_COMPLETION_EVIDENCE`, `TASK_BLOCKED_BY_HUMAN_GATE`, `UNAUTHORIZED_AUTHORITY`, `VERIFIER_IMPERSONATION`, `ALLOWLIST_DENIED`, `PROOF_TIMEOUT`, `PROOF_EXECUTION_FAILED`, `RATE_LIMIT_EXCEEDED`, `LOCK_TIMEOUT`, `CORRUPT_LEDGER`, `HASH_CHAIN_MISMATCH`, `SERIALIZATION`, `IO`).
- **8 Registered MCP Tools (all input DTOs enforce `#[serde(deny_unknown_fields)]` and JSON Schema `additionalProperties: false`):**
  1. `arlog_get_state`: `{ branch?, format?: "handoff" | "json" (default "handoff"), tail_limit?: usize (default 10, 0..=100) }` -> compact YAML text (`<= 16,384` B) or JSON `SessionState`.
  2. `arlog_get_recent_events`: `{ branch?, limit?: usize (default 20, 1..=1000), since_seq?: u64 }` -> JSON `{ branch, count, events }`.
  3. `arlog_append_event`: `{ branch?, actor?, type: "rationale" | "tool_call" | "file_diff" | "state_update", payload: <matching struct> }` -> JSON `Event`. Explicitly rejects `intent`, `proof`, `security_audit`, `human_request`, and `human_decision`. All inbound text fields are wrapped/zeroized before drop.
  4. `arlog_run_proof`: `{ branch?, task, program, args?: Vec<String> (default [], len <= 64) }` -> JSON `Event` (`Proof(GREEN)` and `Proof(RED)` both return `isError: false` with full OS-verified event fields; `AllowlistDenied` / `ProofTimeout` / `ProofExecutionFailed` / `RateLimitExceeded` return `isError: true`).
  5. `arlog_request_human`: `{ branch?, actor?, request_id, task, intent: A2HIntent, question, options?: Vec<String> (default []), blocking?: bool (defaults `true` for `AUTHORIZE`/`ESCALATE`, `false` for `INFORM`/`COLLECT`) }` -> JSON `Event`.
  6. `arlog_record_decision`: `{ branch?, actor?, request_id?, task?, decision, rationale }` -> hardcodes `AuthorityTier::AgentRecorded`, `supersedes_seq: None`, `is_proof_waiver: false` -> JSON `Event`.
  7. `arlog_verify_chain`: `{ branch? }` -> JSON `{ branch, verified: true, verified_events: u64 }`.
  8. `arlog_get_branch_state`: `{ branch?, switch?: bool (default false) }` -> validates & loads target branch state + `list_branches()`; updates in-memory `active_branch` ONLY when `switch == true` and `get_state` succeeds (never mutates `.arlog/HEAD`) -> JSON `{ active_branch, switched, branches, state }`.

## 4. Execution Mechanics

### 4.1 Bounded NDJSON Reader & Atomic Writer (`server.rs`)
1. Allocate one `Zeroizing<Vec<u8>>` with `INITIAL_FRAME_BUF_CAPACITY` (`8,192` B). On every loop iteration, zeroize and `clear()` the buffer before reading.
2. Read via `stdin.by_ref().take((MAX_MCP_FRAME_BYTES + 1) as u64).read_until(b'\n', &mut buf)`:
   - `bytes_read == 0` -> EOF -> return `EXIT_OK` (`0`).
   - `buf.len() > MAX_MCP_FRAME_BYTES` OR (`buf.len() == MAX_MCP_FRAME_BYTES` && `buf.last() != Some(&b'\n')`) -> emit one JSON-RPC `ERR_INVALID_REQUEST` response (`id: null`), log to `stderr`, zeroize `buf`, and return `EXIT_ERROR` (`1`).
   - Trim trailing `\n` and optional `\r`; if trimmed line is empty/whitespace-only, continue without emitting output.
3. Validate UTF-8 and parse JSON; reject top-level non-objects (including batch arrays `[...]`) with `ERR_INVALID_REQUEST` (`id: null`).
4. Serialize every response via `serde_json::to_vec` (compact single-line JSON, zero embedded `\n`), write frame + `b'\n'`, and `flush()`. On `io::ErrorKind::BrokenPipe`, exit cleanly with `EXIT_OK` (`0`).

### 4.2 Protocol State Machine & Actor Resolution (`server.rs`)
- **Startup:** Before reading `stdin`, discover workspace (`discover_workspace_root`), open `WorkspaceRuntime`, and resolve initial `active_branch` (validating `--branch` via `validate_branch_name` if supplied). Any startup error writes to `stderr` only and returns `EXIT_ERROR` (`1`) with zero `stdout` bytes.
- **States:** `Uninitialized` -> `Initialized { default_actor: String }`.
  - `initialize` (in `Uninitialized` or idempotent re-init): validate `jsonrpc == "2.0"`; negotiate `protocolVersion` (`req` if in `SUPPORTED_PROTOCOL_VERSIONS` else `DEFAULT_PROTOCOL_VERSION`); derive `default_actor` from sanitized `params.clientInfo.name` (strip control chars, reject empty/`arlog-verifier`/invalid identifiers -> fallback `DEFAULT_MCP_ACTOR`); return `{ protocolVersion, capabilities: { tools: {} }, serverInfo: { name: "arlog", version: env!("CARGO_PKG_VERSION") } }`.
  - `notifications/initialized` (notification): no response emitted.
  - `ping`: respond `{}` in either state.
  - `tools/list` / `tools/call`: if `Uninitialized`, return `ERR_NOT_INITIALIZED`; if `Initialized`, reload config via `reload_config_if_changed()` before executing `tools/call` (on reload error, return `isError: true` tool error without running the tool).
  - Unknown notification (no `id`): ignore silently (no response). Unknown request (with `id`): return `ERR_METHOD_NOT_FOUND`.
- **Tool Response Format:** Success -> `{ "content": [{ "type": "text", "text": "<yaml_or_json>" }], "isError": false }`. Tool error -> `{ "content": [{ "type": "text", "text": "{\"code\":\"<CODE>\",\"message\":\"<sanitized>\"}" }], "isError": true }`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Inbound line `> 256 KiB` (with or without `\n`) | `Take(262_145).read_until(b'\n')` length check | Emit single `ERR_INVALID_REQUEST` (`id: null`), log `stderr`, exit `1` | `<= 256 KiB + 1 B` |
| Uninitialized workspace at `arlog mcp` startup | `discover_workspace_root` + `WorkspaceRuntime::open` before loop | Write diagnostic to `stderr` only (`stdout` empty), exit `1` | `<= 64` `stat` calls |
| Malformed JSON or JSON-RPC batch array `[...]` | `serde_json` parse / `Value::Object` check | Emit `ERR_PARSE` / `ERR_INVALID_REQUEST` (`id: null`), keep session alive | `<= 256 KiB` |
| `tools/list` or `tools/call` before `initialize` | Lifecycle state check (`Uninitialized`) | Emit `ERR_NOT_INITIALIZED` (`-32002`), keep session alive | `O(1)` |
| Smuggled Tier-2 fields (`authority_tier`, `is_proof_waiver`, `supersedes_seq`) or `intent`/`proof` in `append_event` | `#[serde(deny_unknown_fields)]` + 4-variant enum | Reject with `ERR_INVALID_PARAMS` (`-32602`) before core call | `O(frame_len)` |
| `actor: "arlog-verifier"` impersonation | Forwarded to `CommandService` SAE guard | Record `SecurityAudit`, return `isError: true` (`VERIFIER_IMPERSONATION`) | 1 audit event (SAE-capped) |
| `.arlog/config.json` revoked allowlist or saved invalid JSON mid-session | Per-call bounded `64 KiB` `blake3` digest check | Reload immediately on valid change; fail closed (`isError: true`) on invalid config | `<= 64 KiB` read |
| `arlog_run_proof` with `> 64` args or denied binary / timeout | `MAX_PROOF_ARGS` check + `OsProofVerifier` sandbox | Reject `> 64` args (`ERR_INVALID_PARAMS`); denied/timeout -> `isError: true` + SAE audit | `60 s` / `16 KiB` cap |
| `arlog_get_branch_state` `switch: true` to missing/invalid branch | `validate_branch_name` + `query.get_state` before mutating `active_branch` | Return `isError: true` (`BRANCH_NOT_FOUND` / `INVALID_INPUT`); preserve prior `active_branch` | `O(1)` |
| Secret in inbound JSON-RPC tool arguments | `Zeroizing<Vec<u8>>` line buffer + `Zeroizing<String>` DTOs + `RegexRedactor` | Redact before persistence; zeroize raw line & DTO strings on frame completion/unwind | `<= 256 KiB` |
| `stdin` EOF or `stdout` `BrokenPipe` | `bytes_read == 0` / `ErrorKind::BrokenPipe` | Exit cleanly with `EXIT_OK` (`0`), zero panic, all RAII guards dropped | `O(1)` |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Handshake, Lifecycle, & Protocol Hygiene):** Sending `tools/list` before `initialize` returns `-32002`; `initialize` negotiates `2025-03-26` and `2024-11-05` (with fallback to `2024-11-05` for unknown versions); `notifications/initialized` emits zero bytes; `ping` returns `{}`; `tools/list` lists all 8 exact tool names; every `stdout` line parses as valid single-line JSON-RPC 2.0 with zero stray output.
2. **O2 (State, Recent Events, Append, & Verify):** `arlog_get_state` returns bounded compact YAML (`<= 16,384` B) by default and valid `SessionState` JSON with `format: "json"`; `arlog_append_event` persists `rationale`/`tool_call`/`file_diff`/`state_update`, redacts embedded secrets, blocks `COMPLETED` without proof (`isError: true`, `MISSING_VERIFICATION_PROOF`), rejects `intent`/`proof` (`-32602`), and audits `actor: "arlog-verifier"` (`VERIFIER_IMPERSONATION`); `arlog_get_recent_events` respects `since_seq` and `limit`; `arlog_verify_chain` returns `{ verified: true, verified_events }`.
3. **O3 (OS-Verified Proof Lifecycle via MCP):** Allowlisted failing command records `Proof(RED)` (`isError: false`, `stage: "RED"`, `verified_by_os: true`); allowlisted passing command records `Proof(GREEN)` unlocking `arlog_append_event(state_update: COMPLETED)`; non-allowlisted command returns `isError: true` (`ALLOWLIST_DENIED`) and records a `SecurityAudit` event.
4. **O4 (Two-Tier A2H Boundaries via MCP):** `arlog_request_human` creates a blocking `AUTHORIZE` gate that blocks `COMPLETED` (`TASK_BLOCKED_BY_HUMAN_GATE`); `arlog_record_decision` cannot resolve blocking hard gates (`UNAUTHORIZED_AUTHORITY`), rejects unknown fields (`authority_tier`, `supersedes_seq`, `is_proof_waiver`) with `-32602`, and records valid soft decisions as `AuthorityTier::AgentRecorded`.
5. **O5 (In-Memory Branch Switching Isolation):** After CLI `fork --at N --name retry`, `arlog_get_branch_state({ branch: "retry", switch: true })` switches the server's in-memory `active_branch` to `"retry"`, leaves `.arlog/HEAD` untouched on `"main"`, routes subsequent tool calls without `branch` to `"retry"`, and rejects switching to `"does-not-exist"` without clobbering `"retry"`.
6. **O6 (Live Config Hot-Reload, Oversized Cap, & Failure Hygiene):** Revoking an allowlisted command in `.arlog/config.json` mid-session causes the very next `arlog_run_proof` call to fail with `ALLOWLIST_DENIED` without restarting `serve_mcp`; writing invalid JSON to `.arlog/config.json` fails closed (`isError: true`); a `262,145`-byte inbound line triggers one null-`id` `-32600` response and exits `1`; malformed JSON and `[...]` batches return protocol errors and keep the session alive; `BrokenPipe` and EOF exit `0`; uninitialized workspace exits `1` with empty `stdout`.
7. **O7 (Multi-Process CLI + MCP Concurrency Torture Test):** Spawn 8 concurrent real `arlog` child processes (4 `arlog mcp` stdio sessions sending 10 `arlog_append_event` calls each + 4 CLI worker loops issuing `goal` / `decide` commands = >= 60 concurrent writes against one `.arlog/` workspace). Assert all processes exit `0`, zero lock timeouts/corruptions occur, total persisted events equal exact submitted count with strictly contiguous `seq = 1..=N` and unique ULIDs, and `arlog verify` exits `0`.
