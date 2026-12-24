# Requirements Brief 38 — `v2.3.3` Core & MCP Integrity Bugfixes

- **Status:** FROZEN
- **Release Target:** `v2.3.3` (patch release — P0 integrity bugfixes only; zero new CLI subcommands, zero new MCP tools, zero new crates)
- **Origin:** Post-`v2.3.2` codebase audit & `ADR-0010` Phase 1 (Slice 38)

## 1. Problem & Success Criteria

Five correctness and integrity defects exist in the `v2.3.2` core and MCP runtime: a long-lived MCP server that starts under a policy-seal mismatch remains stuck on locked-down default config even after a human runs `arlog policy seal`; `arlog verify` and `arlog_get_audit_digest` silently ignore unrecovered truncated/corrupt bytes at EOF of a log segment; `arlog tail --follow` with active filters can permanently drop events appended between its initial read and follow-cursor lookup; `arlog session new --carry-open` drops unresolved non-blocking `Clarify`/`Choice` requests for tasks without a prior task record; and a long-lived MCP server switched to a forked branch fails with sticky `BranchNotFound` errors after an external `arlog session new`.

**Success Criteria:**
1. Starting MCP under a policy-seal mismatch or invalid seal keeps locked-down defaults while unverified, and running `arlog policy seal` externally without modifying `.arlog/config.json` causes the next MCP call to parse and apply the newly sealed config immediately (no server restart required).
2. `arlog verify` and `arlog_verify_chain` fail closed whenever an unrecovered torn tail exists on the target branch or any ancestor branch in its fork chain; `arlog_get_audit_digest` remains operational while reporting `chain_verified = false`, `integrity_ok = false`, and a `CRITICAL` chain-integrity risk flag naming the unrecovered torn tail.
3. Filtered `arlog tail --follow` derives its initial output and follow-loop starting sequence from the exact same read snapshot, never skipping concurrently appended events.
4. `arlog session new --carry-open` preserves every unresolved pending human gate whose task is not `COMPLETED` or `CANCELLED`, including pre-task non-blocking `Clarify`/`Choice` requests with no task record.
5. When an external `arlog session new` rolls over the workspace while MCP's cached branch is a fork absent from the new session, read-only MCP tools omitting `branch` automatically resync to the new session's default branch, while mutating MCP tools omitting `branch` fail closed with an explicit session-rollover remediation until resynced.

## 2. Explicit Non-Goals

- Slice 39 security hardening (`policy_seal.rs` `O_NOFOLLOW`/lock checks, non-argv passphrase flags), documentation sync, and multi-OS CI workflows.
- New CLI subcommands, new MCP tools, new third-party dependencies, or changes to the BLAKE3 hash-chain / `ARLOGBN2` wire formats.
- Performance refactors (`O(N^2)` filestore checkpointing, `read_full_chain` cloning elimination — deferred to Slice 44).
- Changing routine read-only views (`status`, `tail`, `get_state`) to fail hard on unrecovered torn tails.

## 3. Actors & Trust Model

- **Tier-1 Agent (untrusted inputs, offline MCP):** Issues read and write MCP calls over a long-lived stdio session across external config seals and session rollovers. Must never apply unsealed config and must never silently write to `main` when it believes it is targeting an expired fork.
- **Tier-2 Human Operator (trusted authority, CLI):** Runs `arlog policy seal`, `arlog session new --carry-open`, `arlog verify`, `arlog tail --follow`, and `arlog unhalt` concurrently with an active MCP server.
- **Read-Only Auditor (`arlog mcp --read-only`):** Must retain diagnostic visibility into damaged ledgers (including unrecovered torn tails) without receiving false-positive `integrity_ok = true`.
- **Concurrency & Fault Model:** Existing single-writer workspace file lock, concurrent external CLI invocations, and crash-induced truncated trailing bytes at segment EOF.

## 4. Core Invariants & Hard Bounds

1. **Applied-vs-Unapplied Config Isolation:** Runtime config-reload caching tracks only the digest of the last *actually parsed and applied* trusted config, never the digest of a rejected or unsealed config fallback. Existing `64 KiB` (`65,536 B`) config size cap unchanged.
2. **Torn-Tail Verification Parity:** Any unrecovered trailing partial/corrupt bytes on the active branch or an ancestor branch MUST fail strict verification (`arlog verify`, `arlog_verify_chain`) and MUST mark read-only audit digests as `chain_verified = false`, `integrity_ok = false`, with a `CRITICAL` chain-integrity flag bounded by existing `512 B` flag-detail and `512..=16,384` char digest caps.
3. **Single-Snapshot Follow Cursor:** Filtered tail queries compute matching events and the scanned tip sequence from a single read lock acquisition; existing `1..=1,000` event limit and `1,000`-event follow batch cap remain unchanged.
4. **Non-Terminal Gate Rollover Completeness:** `session new --carry-open` carries every unresolved gate in `pending_gates` whose task status is open or absent (dropping only gates whose task is `COMPLETED` or `CANCELLED`), preserving deterministic ordering by request sequence and request ID within existing `256 KiB` event and rollover bounds.
5. **Session-Scoped MCP Branch Safety:** MCP pairs its cached default branch with the active session ID. Explicit `branch` tool arguments always validate strictly against the current session. Omitted `branch` after external rollover seamlessly follows `main` if the cached branch exists in the new session, auto-resyncs to the new default branch on read-only tools when the cached fork is missing, and fails closed on mutating tools when the cached fork is missing. Existing `262,144 B` MCP frame cap unchanged.
6. **Backward Compatibility & Hexagonal Purity:** `src/core/` retains zero OS/filesystem/process/network dependencies, `#![forbid(unsafe_code)]` and `panic = "unwind"` hold, and all existing `v1.0–v2.3` ledgers verify identically.

## 5. Failure & Edge-Case Policy

- **Invalid JSON or invalid schema after `arlog policy seal`:** Reload fails closed with a serialization/validation error without panicking and without overwriting the last trusted in-memory runtime.
- **Mid-session config tampering followed by seal:** Tampered bytes are never applied while mismatched; if the human subsequently seals those exact bytes, the next MCP call parses and applies them.
- **Torn tail in a parent/ancestor branch of a fork:** Strict `verify` fails closed and `audit` reports `CRITICAL` chain integrity failure even when the child branch's own local segment is clean.
- **Empty filtered initial tail (`0` matching events):** Follow cursor still advances to the exact scanned tip sequence of that snapshot so subsequent polls neither replay history nor drop concurrent writes.
- **Explicit `branch` on MCP after rollover:** Always returns `BranchNotFound` when the named branch does not exist in the new session (no silent redirection for explicit arguments).
- **Non-blocking `INFORM` events:** Remain excluded from `pending_gates` (per `v2.3.2`) and are therefore never carried as pending gates on rollover.

## 6. Open Risks / Deferred Decisions

- **Deferred:** `policy_seal.rs` `O_NOFOLLOW`/inode checks, `.arlog/lock` around auto-seal, non-argv passphrase flags, docs sync, and multi-OS CI (Slice 39); incremental filestore checkpointing (Slice 44).
- **Residual risk:** Normal read-only queries (`status`, `tail`, `get_state`) still show only committed valid prefix events if a torn tail exists prior to the next write or `verify`/`audit` run; this is intentional to match existing crash-recovery semantics while guaranteeing `verify` and `audit` never report false integrity.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| Torn-tail handling across read surfaces | Fail closed on `verify` / `arlog_verify_chain`; report `chain_verified = false` + `CRITICAL` flag in `arlog_get_audit_digest`; keep routine `status`/`tail`/`get_state` tolerant | Fail hard on every read surface (including audit & status); keep ignoring torn tails on verify | Routine `status`/`tail` may display the committed prefix until the next write, `verify`, or `audit` surfaces the torn tail |
| MCP cached branch after external session rollover | Pair cached branch with session ID: auto-resync read-only tools omitting `branch` to new default branch; fail closed on mutating tools omitting `branch` until resynced | Auto-reset blindly on mutating tools too; fail closed on read-only tools as well | An agent attempting a blind mutation immediately after an external rollover must make one read/switch call before mutating |
| Rollover gate filtering on `--carry-open` | Carry all unresolved `pending_gates` whose task is not `COMPLETED` or `CANCELLED` (including tasks with no task record) | Carry only gates matching carried open `TaskRecord`s; carry all gates unconditionally including closed tasks | An orphan non-blocking question opened for a task that was never formally started or cancelled will continue carrying across rollovers until resolved |
