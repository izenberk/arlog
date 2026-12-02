# Requirements Brief: 08 — Lightweight Stdio MCP Server & Multi-Process Concurrency

**Status:** LOCKED  
**Slice:** `08-mcp-server`  
**Architecture Reference:** `docs/BLUEPRINT.md`

---

## 1. Problem & Success Criteria

Implement the daemonless, synchronous stdio JSON-RPC 2.0 Model Context Protocol (MCP) inbound adapter wired into `arlog mcp`, exposing all 8 standard agent tools (`arlog_get_state`, `arlog_get_recent_events`, `arlog_append_event`, `arlog_run_proof`, `arlog_request_human`, `arlog_record_decision`, `arlog_verify_chain`, `arlog_get_branch_state`) over the existing core command and query services. Success is observable when an MCP host completes the protocol handshake and invokes all 8 tools over newline-delimited JSON on `stdin`/`stdout` with zero non-protocol bytes ever emitted to `stdout`, strict Tier 1 (`AgentRecorded`) authority enforcement, immediate pickup of `.arlog/config.json` changes without server restart, clean EOF/broken-pipe shutdown, and a multi-process CLI+MCP torture test proving zero corruption or sequence collisions under concurrent writes.

## 2. Explicit Non-Goals

- Asynchronous runtimes, multi-threaded request execution within a single MCP process, or HTTP/SSE/network transports — excluded from v1.0 (parallelism is multi-process across OS file locks).
- LSP-style `Content-Length` framing and JSON-RPC 2.0 batch request arrays — excluded from v1.0 in favor of single-object NDJSON framing.
- MCP protocol extensions beyond Tools (`resources`, `prompts`, `sampling`, `roots`, live event push subscriptions) — excluded from v1.0.
- Exposing CLI-only human operations (`init`, `goal`, `fork`, Tier 2 `decide`/`approve`/`revoke`, `unhalt`) or mutating `.arlog/HEAD` on disk via MCP — excluded to preserve human sovereignty and multi-agent isolation.
- Filtering `arlog_get_recent_events` by ULID (`since_id`) — explicitly cut from v1.0 in favor of monotonic `since_seq`.

## 3. Actors & Trust Model

- **AI Agent via MCP Host (Untrusted Tier 1 `AgentRecorded` Caller):** Connects over local `stdin`/`stdout` pipes (e.g., IDE or CLI coding agent). All inbound JSON-RPC frames and tool arguments are treated as untrusted, potentially secret-bearing, and potentially adversarial.
- **Authority & Impersonation Boundary:** Every write originating from MCP is unconditionally locked to Tier 1 (`AgentRecorded`). MCP inputs cannot supply or escalate authority tier, issue proof waivers, supersede prior decisions, resolve blocking hard gates (`AUTHORIZE`/`ESCALATE`), set the top-level branch goal (`intent`), forge `Proof`/`SecurityAudit` events, or impersonate `arlog-verifier`.
- **Caller Actor Identity:** Defaults to a sanitized identifier derived from the MCP client name reported during `initialize` (fallback: `agent-mcp`). Callers may pass an optional per-call `actor` override, which remains validated and still rejects `arlog-verifier` (recording a security audit violation).
- **Multi-Process Concurrency:** Multiple independent `arlog mcp` processes and concurrent `arlog` CLI invocations share one `.arlog/` workspace safely via transactional OS file locks and fail-fast 5-second lock timeouts. Each MCP process processes its own `stdin` requests sequentially one at a time.

## 4. Core Invariants & Hard Bounds

1. **Strict `stdout` Purity & Transport Framing:**
   - `stdout` emits exclusively valid newline-delimited JSON-RPC 2.0 response frames (one serialized object terminated by `\n`, zero embedded newlines); all diagnostics, startup errors, and warnings go strictly to `stderr`.
   - Every response frame is written atomically and flushed before reading the next request.
2. **Protocol Lifecycle & Handshake:**
   - Require `initialize` before accepting `tools/list` or `tools/call`; accept `notifications/initialized` and `ping`, silently ignore unknown notifications (requests without an `id`), and reject pre-initialization tool calls with a JSON-RPC protocol error.
3. **In-Memory Branch Context (`arlog_get_branch_state`):**
   - Each `arlog mcp` process maintains an in-memory active branch initialized from `--branch` (if provided) or `.arlog/HEAD`.
   - `arlog_get_branch_state` inspects a branch's state, lists available branches, and may optionally switch the process's in-memory active branch after validating the target branch exists; it never mutates `.arlog/HEAD` on disk. Every branch-scoped tool also accepts an optional explicit `branch` override.
4. **Live Config Reloading:**
   - Before executing tool calls, detect changes to `.arlog/config.json` (metadata/content change) and reload the allowlist and custom redaction rules so human revocations take effect immediately without restarting the MCP process; fail closed if the updated config is invalid.
5. **Tool Surface Constraints:**
   - `arlog_get_state`: defaults to token-efficient compact YAML handoff (`<= 16,384` bytes, default `tail_limit = 10`, max `100`), with an optional format toggle for structured JSON state.
   - `arlog_get_recent_events`: filters by optional `since_seq` only (`limit` default `20`, bounded `1..=1,000`).
   - `arlog_append_event`: restricted strictly to the 4 non-goal, non-privileged event kinds (`rationale`, `tool_call`, `file_diff`, `state_update`); preserves proof-gated `COMPLETED` enforcement and blocking-gate checks.
   - `arlog_run_proof`: executes direct program + argv only under the strict allowlist (`60 s` default timeout, `16,384` bytes output cap, zero shell wrapper) and never holds the workspace lock while the child process runs.
   - `arlog_request_human`: submits `HumanRequest` events (including blocking `AUTHORIZE`/`ESCALATE` gates) with redacted inputs.
   - `arlog_record_decision`: records Tier 1 `AgentRecorded` soft decisions bound to the active session only; never exposes `authority_tier`, `supersedes_seq`, or `is_proof_waiver` parameters.
   - `arlog_verify_chain`: verifies the full BLAKE3 hash chain from genesis to tip on the target branch.
6. **Hard Bounds:**
   - Maximum inbound JSON-RPC frame size on `stdin`: `262,144` bytes (`256 KiB`) per line.
   - Maximum single persisted event size: `65,536` bytes (`64 KiB`); maximum pre-redaction text ceiling: `131,072` bytes (`128 KiB`).
   - Maximum compact handoff output: `16,384` bytes (`16 KiB`); `tail_limit` bounded `0..=100` (default `10`).
   - Maximum `arlog_get_recent_events` `limit`: `1,000` (default `20`, minimum `1`).
   - Workspace upward discovery depth cap: `64` parent directories; workspace lock wait timeout: `5` seconds; proof execution timeout: `60` seconds (or per-allowlist override); proof output cap: `16,384` bytes (`16 KiB`).
   - Maximum `.arlog/config.json` reload size: `65,536` bytes (`64 KiB`).

## 5. Failure & Edge-Case Policy

- **Uninitialized Workspace at Startup:** Fail fast before entering the stdio loop—write a clear diagnostic to `stderr`, write zero bytes to `stdout`, and exit non-zero (`1`).
- **Oversized Inbound Frame (`> 256 KiB`):** Emit a single JSON-RPC invalid-request error frame (null `id`), log a diagnostic to `stderr`, and terminate the process cleanly with a non-zero exit code without attempting an unbounded drain.
- **Malformed JSON, Batch Arrays, or Unknown Methods/Tools:** Emit a standard JSON-RPC 2.0 protocol error response (parse error, invalid request, method not found, or invalid params) and keep the session alive for valid subsequent frames.
- **Domain, Policy, & Runtime Tool Failures:** Return a successful JSON-RPC response containing an MCP tool error (`isError: true`) with a stable machine-readable error code and sanitized, actionable message for domain/runtime failures (e.g., `MissingVerificationProof`, `AllowlistDenied`, `BranchHalted`, `TaskBlockedByHumanGate`, `RateLimitExceeded`, `LockTimeout`, `PayloadLimitExceeded`, `BranchNotFound`, `HashChainMismatch`, invalid reloaded config) so the agent can inspect and recover.
- **Invalid Target Branch on Switch:** Reject switching the in-memory active branch if the target branch is invalid or does not exist, leaving the previous in-memory active branch unchanged.
- **Halted Branch:** Read tools (`arlog_get_state`, `arlog_get_branch_state`, `arlog_verify_chain`) still report halt status/integrity diagnostics; write tools fail closed with a tool-level error citing the halt reason.
- **Clean Shutdown (`stdin` EOF or `stdout` Broken Pipe):** Exit cleanly with code `0`, emitting no panic trace and guaranteeing all RAII lock and memory-zeroization guards drop cleanly.

## 6. Open Risks / Deferred Decisions

- `since_id` (ULID-to-sequence lookup) for `arlog_get_recent_events` — `DEFERRED` to v1.1+.
- LSP `Content-Length` framing and JSON-RPC batch request arrays — `DEFERRED` to post-v1.0 unless an MCP host strictly requires them.
- MCP live subscriptions / server-initiated notifications for tailing ledger events — `DEFERRED` to post-v1.0.
- Non-Unix Windows named-pipe / locking parity and randomized power-loss fault injection — `DEFERRED` to post-v1.0 hardening.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Branch Switching Scope** | In-memory per-process active branch (never mutates `.arlog/HEAD` on disk), overridable per tool call | Strictly stateless (no switching) / Mutating `.arlog/HEAD` on disk | Process holds minimal mutable state and resets to `.arlog/HEAD` on restart |
| **Config Freshness** | Reload `.arlog/config.json` on change before tool calls; fail closed on invalid config | Load once at startup (immutable for process lifetime) | Lightweight stat/reload check per call and immediate failure if a human saves malformed JSON |
| **Oversized Frame Policy** | Hard `256 KiB` cap with fail-closed error frame and clean non-zero process exit | Unbounded line read / Bounded `1 MiB` drain and continue | One accidentally oversized request restarts the MCP server and resets in-memory branch context |
| **Goal Sovereignty in `arlog_append_event`** | Restrict MCP append to 4 variants (`rationale`, `tool_call`, `file_diff`, `state_update`); keep `intent` CLI-only | Allow agents to overwrite branch `goal` (`intent`) via MCP | Agents cannot initialize the branch goal if the developer omitted `arlog goal` |
| **Recent Events Cursor (`since_id`)** | Support `since_seq` only in v1.0; defer `since_id` | Full-log ULID scan for `since_id` | Callers must track integer `seq` rather than ULID `id` for incremental polling |
| **Error Reporting Split** | MCP tool errors (`isError: true` + code) for domain/policy failures; JSON-RPC errors for protocol/framing failures | Returning JSON-RPC protocol errors for all domain failures | Adapter must maintain explicit error-classification mapping between protocol and tool layers |
