# Requirements Brief: 04 — Verifier & Process Sandbox Adapter

**Status:** LOCKED  
**Slice:** `04-verifier-sandbox`  
**Architecture Reference:** `docs/BLUEPRINT.md`

---

## 1. Problem & Success Criteria

Implement the local OS proof-execution adapter that runs verification commands directly on behalf of `arlog` under a strict allowlist, scrubbed environment, bounded output capture, secret redaction with memory zeroization, and process-group lifecycle cleanup. Success is observable when disallowed programs or argument prefixes are rejected before process creation, permitted commands execute directly without a shell in the workspace directory with a scrubbed environment, runaway output floods stay within tight memory and total-drain ceilings, timed-out or leaky descendant process groups are completely terminated, and every returned output snippet is redacted, zeroized in raw memory, and strictly within the configured byte cap.

## 2. Explicit Non-Goals

- Ledger persistence, proof event creation, security audit logging, and rate-guard accounting — deferred to Slice `05`.
- OS kernel sandboxing (Linux namespaces, seccomp filters, Landlock, containers, or network isolation) — excluded from v1.0.
- User-configurable environment variable passthrough in workspace configuration — deferred to v1.1.
- Wildcard argument matching (such as `*`) in allowlist rules — excluded from v1.0.
- Interactive terminal/TTY attachment or streaming stdin into proof commands — excluded from v1.0.
- Asynchronous execution runtime — excluded from v1.0.

## 3. Actors & Trust Model

- **Callers (CLI / MCP via Core Service — Untrusted Command & Argument Inputs):** Program names and argument vectors may originate from AI agents or automation hooks and must be treated as hostile until validated against workspace allowlist rules and input bounds.
- **Executed Child Processes & Descendants (Untrusted Runtime Behavior):** Even allowlisted developer tools can hang, fork background grandchildren that hold output pipes open, leak ambient secrets, or flood standard output and error at gigabytes per second.
- **Host Environment (Secret-Bearing):** The parent process environment is assumed to contain sensitive credentials that must not be exposed to child processes.
- **Concurrency:** The verifier is stateless and executes strictly outside the workspace ledger lock so concurrent or long-running proof commands never block ledger reads or writes.

## 4. Core Invariants & Hard Bounds

1. **Direct Invocation & Fail-Closed Allowlist:**
   - Commands execute directly with an explicit argument vector; shell and command wrappers are always rejected.
   - Program matching is literal against configured allowlist rules (no implicit path or basename equivalence for arbitrary executable paths).
   - Empty allowed argument prefixes on a rule permit zero arguments only.
   - Non-empty allowed argument prefixes match whole leading argument tokens in order (e.g., prefix `"test"` permits `["test", "--lib"]` and rejects `["test-evil"]`; multi-token prefixes match consecutive leading tokens).
2. **Process-Level Containment & Scrubbed Environment:**
   - Every child runs in its own isolated process group, pinned to the workspace root working directory, with standard input closed/null.
   - Only a fixed built-in safe allowlist of non-secret OS and standard toolchain environment variables is forwarded (`PATH`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `TEMP`, `TMP`, `TERM`, `LANG`, `LC_ALL`, `TZ`, `NO_COLOR`, `CI`, `CARGO_HOME`, `RUSTUP_HOME`, `GOPATH`, `GOMODCACHE`, `VIRTUAL_ENV`, `NODE_PATH`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`); all other ambient variables are stripped.
3. **Timeout Precedence & Process-Group Cleanup:**
   - If the matching allowlist rule specifies a timeout override, that rule timeout takes precedence over the caller-supplied timeout; otherwise the caller-supplied timeout applies (default `60 seconds`). Effective timeout must be within `1..=3600 seconds`.
   - On timeout, send a graceful termination signal to the entire child process group, wait up to a `2-second` grace window, then hard-kill the entire process group and reap the child.
   - On normal main-process exit, drain remaining pipe output for up to `200 milliseconds`, then terminate any lingering processes in the child process group so orphaned descendants holding pipes open cannot hang execution.
4. **Bounded Merged Output, Redaction & Zeroization:**
   - Standard output and standard error are merged in arrival order into a single bounded capture pipeline (no unbounded RAM buffering).
   - Capture retains an asymmetric head/tail budget of `4 KB` (`4,096` bytes) head and `12 KB` (`12,288` bytes) tail within the `16 KB` (`16,384` bytes) default cap (scaled proportionally if a smaller cap is requested, preserving a `1:3` head-to-tail ratio).
   - All raw unredacted output buffers are passed through the secret redactor and zeroized in RAM before returning (including on timeout, error, or stack unwind).
   - The final post-redaction UTF-8 output snippet (including any truncation marker) is strictly guaranteed to be `<= max_output_bytes` and valid UTF-8 on character boundaries.
5. **Hard Bounds:**
   - Default proof timeout: `60 seconds`; allowed range: `1..=3600 seconds`.
   - Timeout graceful-termination window before hard kill: `2 seconds`.
   - Post-exit pipe drain window before reaping lingering descendants: `200 milliseconds`.
   - Default maximum final output snippet size: `16 KB` (`16,384` bytes); minimum accepted caller cap: `256 bytes`; maximum accepted caller cap: `16 KB` (`16,384` bytes).
   - Head/tail retention split: `25%` head / `75%` tail (`4 KB` / `12 KB` at the `16 KB` default).
   - Total raw output drain ceiling per execution: `64 MB` (`67,108,864` bytes).
   - Maximum argument count: `128` arguments.
   - Maximum single argument length: `4 KB` (`4,096` bytes).
   - Maximum combined argument vector length: `32 KB` (`32,768` bytes).
   - Disallowed argument content: NUL bytes (`\0`) are rejected before process creation.

## 5. Failure & Edge-Case Policy

- **Allowlist Rejection:** Unknown program, disallowed wrapper, non-matching argument prefix, or arguments supplied to a zero-prefix rule fail closed with an allowlist-denied error before spawning any process.
- **Invalid Caller Parameters:** Invalid program name, NUL bytes in arguments, argument count/size bounds exceeded, timeout outside `1..=3600 seconds`, or output cap outside `256..=16,384 bytes` fail closed with an invalid-input error before spawning.
- **Process Spawn Failure:** Missing binary on `PATH`, non-executable target, or OS spawn failure returns a proof-execution-failed error.
- **Non-Zero Exit Code:** A command that executes and exits non-zero returns a normal execution result carrying the non-zero exit code and redacted snippet (required to record reproduction-stage failures).
- **External Signal Termination (Non-Timeout):** A child terminated by an OS signal maps to exit code `128 + signal_number` (guaranteed non-zero) with `timed_out = false`.
- **Timeout Expiration:** Terminate the process group (`2s` graceful then hard kill), redact and zeroize captured output, and return an execution result with `timed_out = true`, non-zero exit code, and the redacted partial snippet.
- **Output Flood Exceeding `64 MB`:** Terminate the child process group immediately, zeroize raw buffers, and return a proof-execution-failed error describing output flood termination.
- **Redaction Expansion Beyond Cap:** If replacing a secret with a longer redaction marker pushes the assembled snippet past `max_output_bytes`, re-trim cleanly on valid UTF-8 boundaries while preserving head, truncation marker, and tail without slicing inside a redaction marker.
- **Non-UTF-8 Child Output:** Decode lossily to valid UTF-8 before redaction so binary noise never breaks snippet serialization.
- **Host Safety on Unwind/Drop:** Dropping an in-flight child handle on error or panic guarantees process-group termination and reaping under stack unwinding.

## 6. Open Risks / Deferred Decisions

- Custom environment variable passthrough in workspace configuration — `DEFERRED` to v1.1.
- Kernel-level filesystem/network sandboxing (namespaces, Landlock, seccomp) — `DEFERRED` to post-v1.0.
- `PATH` poisoning risk if the user's host `PATH` includes writable directories (e.g., `.`) — accepted under v1.0 local-developer threat model; users can pin absolute executable paths in allowlist rules for stricter control.
- Secret straddling the head/tail truncation cut boundary in pathological >`16 KB` output — mitigated by redacting overlapping boundary context before discarding middle chunks so boundary-straddling secrets are scrubbed before truncation.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Sandbox Boundary** | Process-level containment + fixed built-in safe environment allowlist | Kernel namespaces/seccomp; inheriting full host environment | Projects needing custom host env vars for tests must wait for v1.1 passthrough or load test fixtures locally |
| **Allowlist Prefix Matching** | Literal program match, whole-token leading prefixes, empty prefixes = zero args | Implicit basename matching; permissive empty prefix = any args; `"*"` wildcard | Allowlist configuration must explicitly enumerate every permitted subcommand prefix |
| **Timeout Return & Teardown** | `2s` graceful process-group kill then hard kill; return structured result with `timed_out = true` and redacted partial output | Immediate hard kill; returning a bare timeout error with no partial output | Adds up to `2s` teardown latency past timeout and requires core service callers to check `timed_out` explicitly |
| **Post-Exit Descendant Handling** | Drain pipes for `200ms` after main exit then terminate process group | Wait for full pipe EOF until proof timeout | Background daemons intentionally spawned by a test script are terminated after `200ms` |
| **Output Layout & Flood Cap** | Arrival-ordered merged stream, `1:3` (`4 KB`/`12 KB`) head/tail split, `64 MB` total drain ceiling | Separate stdout/stderr sections; `50/50` split; unbounded drain until timeout | Diagnostic distinction between stdout and stderr is merged, and legitimate commands emitting >`64 MB` are aborted |
