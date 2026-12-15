# Requirements Brief 37 — `v2.3.2` Windows & Node Dogfood Hardening Patch

- **Status:** FROZEN
- **Release Target:** `v2.3.2` (patch release — bug fixes & hardening only; zero new CLI subcommands, zero new MCP tools, zero new crates)
- **Origin:** Empirical dogfood from `westride-learn` (Windows 11, Node.js 24, Vitest 5, Claude Code, `arlog v2.3.1`)

## 1. Problem & Success Criteria

Real-world Windows + Node dogfooding surfaced five concrete friction and correctness defects in `v2.3.1`: out-of-the-box `--preset node` proofs fail to spawn `npm.cmd` on Windows, PowerShell and Git Bash/MCP split out-of-workspace config paths between `%APPDATA%` and `%HOME%`, raw Vitest ANSI escapes double persisted proof byte size and can obscure zero-test detection, routine multi-file feature diffs trigger false-positive `TEST_SUITE_MODIFIED` flags, and non-blocking `INFORM` notifications linger indefinitely in `pending_gates`.

**Success Criteria:**
1. A fresh `arlog init --preset node` ledger runs `npm test` and `npx ...` cleanly on Windows, macOS, and Linux using one portable `.arlog/config.json` with zero manual edits.
2. On Windows, PowerShell, CMD, Git Bash, and MCP resolve the identical out-of-workspace directory for policy seals, Ed25519 keystores, and sync remotes.
3. Persisted proof snippets are free of ANSI escape sequences, raw output integrity hashes (`output_blake3`) remain exact, and Vitest zero-test output triggers `ZERO_TESTS_DETECTED` even when colored.
4. Routine net-additive multi-file diffs that touch test files no longer trigger false-positive `TEST_SUITE_MODIFIED` alerts, while runner manifest edits and net test deletions remain flagged.
5. Non-blocking `INFORM` requests persist in the event log without polluting `pending_gates`, and all existing `v1.0–v2.3` ledgers verify identically.

## 2. Explicit Non-Goals

- New CLI subcommands (`arlog suite`, `arlog audit`, `arlog session list` / `--session` — deferred to Slice 38 / `v2.4.0`).
- New MCP tools, wire schema breaking changes, or new third-party dependencies.
- Windows CI release binary packaging and cross-platform `arlog update` transport.
- Cross-task proof reuse or non-code task proof waivers.
- Lowering the default `16 KiB` `green_output_max_bytes` cap in init presets.

## 3. Actors & Trust Model

- **Tier-1 Agent (constrained / untrusted inputs):** Submits proof arguments, `file_diff` checkpoints, and `HumanRequest` events via offline MCP. Proof arguments and workspace files are treated as untrusted inputs capable of attempting `cmd.exe` metacharacter injection or working-directory binary planting.
- **Tier-2 Human Operator (trusted authority):** Runs `arlog init`, `arlog policy seal`, `arlog machine init`, and `arlog verify` across heterogeneous Windows shells (PowerShell, CMD, Git Bash) or Unix terminals.
- **Proof Subprocess Output (untrusted data):** Stdout/stderr may contain arbitrary ANSI control sequences, prompt-injection payloads, or flood output up to the capture ceiling.
- **Concurrency:** Existing single-writer workspace file lock and stateless read-only verification/audit remain unchanged.

## 4. Core Invariants & Hard Bounds

1. **OS-portable config:** `.arlog/config.json` keeps bare program names (`npm`, `npx`); extension resolution happens only at Windows execution time without mutating config.
2. **No CWD binary planting:** Windows `PATH` resolution for bare allowlisted programs skips empty entries, `.`, relative paths, and paths inside the workspace root, and scans at most **256** `PATH` entries in order (`.exe` → `.cmd` → `.bat`).
3. **Fail-closed batch execution:** Any Windows execution targeting a `.cmd` or `.bat` file (whether resolved via `PATH` or configured directly) MUST reject forbidden `cmd.exe` metacharacters (`&`, `|`, `^`, `%`, `!`, `<`, `>`, `"`, CR, LF, NUL, backtick, `;`, `(`, `)`) in every argument and in the resolved path before spawning. Forbidden shell wrapper names remain blocked both before and after extension resolution.
4. **Expanded Windows safe env baseline:** Scrubbed Windows proofs pass `USERPROFILE`, `SYSTEMROOT`, `PATHEXT`, `APPDATA`, `LOCALAPPDATA`, and `SystemDrive` alongside the existing safe baseline. Hard-denied env vars remain non-bypassable.
5. **Single Windows user-state root:** On Windows, out-of-workspace directory precedence is `explicit ARLOG_*_DIR` → `XDG_CONFIG_HOME` → `APPDATA` → `HOME` across policy seals, keystores, and sync remotes.
6. **Raw hash vs. clean snippet:** `output_blake3` hashes exact raw stdout/stderr bytes prior to ANSI stripping or truncation. Persisted `output_snippet` strips ANSI CSI/OSC/ESC sequences in a single linear pass within the existing **16,384-byte** (`16 KiB`) cap (`64 MiB` drain ceiling unchanged).
7. **Scrubbed color suppression:** Scrubbed proofs inject `NO_COLOR=1` unless `NO_COLOR` is explicitly blocked by `proof_env.extra_deny` (if host already provides `NO_COLOR`, it is preserved). Inherit mode leaves host env unmodified.
8. **Zero-test detection:** `output_indicates_zero_tests` strips ANSI before matching and includes Vitest's `"no test files found"` indicator.
9. **Narrowed `TEST_SUITE_MODIFIED`:** Always flag test-runner manifests (`package.json`, `Cargo.toml`, `pyproject.toml`, `vitest.config.*`, `jest.config.*`, etc.). Flag test files only when `removed > added` (net shrinkage) or when every path in the diff is a test file and `removed > 0`.
10. **Clean `pending_gates` & chain compatibility:** Non-blocking `INFORM` (`intent == INFORM && !blocking`) persists to the hash-chained event log but is excluded from `pending_gates`. Existing `v1.0–v2.3` ledgers verify with identical BLAKE3 hashes.

## 5. Failure & Edge-Case Policy

- **Bare program not found on Windows `PATH`:** Fail closed with `PROOF_EXECUTION_FAILED`; never fall back to the workspace directory or invoke `cmd.exe /c`.
- **Forbidden metacharacter on `.cmd`/`.bat`:** Reject before process spawn with a clear fail-closed error and remediation message (never attempt shell escaping).
- **Windows legacy `%HOME%\.config\arlog` state:** When policy seal or keystore is absent in `%APPDATA%\arlog` while a legacy file exists in `%HOME%\.config\arlog`, fail closed (never silently fall back) and include an actionable remediation hint naming both paths so the operator can migrate or re-seal.
- **Malformed/unterminated ANSI escape sequence:** Strip defensively in linear time without panicking, looping, or splitting multi-byte UTF-8 characters.
- **Blocking `INFORM` or non-`INFORM` requests:** Preserve existing `pending_gates` insertion and resolution semantics unchanged.

## 6. Open Risks / Deferred Decisions

- **Deferred:** Windows CI release artifacts & cross-platform `arlog update` (`#3`), `arlog suite` CLI (`#7`), `arlog audit` CLI (`#9`), cross-task clean-tree proof reuse (`#5`), `digest_truncated` diagnostic path reporting (`#10`), and Slice 38 (`arlog session list` + `--session`).
- **Residual risk:** A legitimate `.cmd`/`.bat` argument containing quotes or `&`/`|` (e.g., complex inline regex filter) will be rejected; users needing arbitrary metacharacters must invoke a native `.exe` or wrap the invocation in a `package.json` script.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| Windows `.cmd`/`.bat` proof dispatch | Resolve bare allowlisted names via `PATH` (`.exe`→`.cmd`→`.bat`), skip CWD/workspace, fail closed on `cmd.exe` metacharacters, expand Windows safe env baseline | Keep `.cmd` unsupported; emit `npm.cmd` in Windows preset | `.cmd`/`.bat` arguments with `cmd.exe` metacharacters are rejected and must use a script or native `.exe`; slightly wider Windows env baseline (`APPDATA`/`LOCALAPPDATA`) |
| Windows `APPDATA` vs. `HOME` precedence | Prefer `APPDATA` ahead of `HOME`; fail closed with remediation hint when legacy `%HOME%\.config\arlog` file exists | Silent read-fallback to `%HOME%\.config\arlog` | Existing Windows Git Bash users who sealed/initialized under `HOME` must perform a one-time file move or `arlog policy seal` |
| Proof output ANSI & cap policy | Strip ANSI from persisted `output_snippet` (raw bytes hashed in `output_blake3`), inject `NO_COLOR=1` in scrub mode, keep `16 KiB` default cap | Lower preset `green_output_max_bytes` to `4 KiB`; keep raw ANSI | Passing runs with very long uncolored output still use up to `16 KiB` unless the user configures `green_output_max_bytes`; ANSI formatting is removed from stored snippets |
| `TEST_SUITE_MODIFIED` & `INFORM` scope | Narrow test-file flagging to `removed > added` or test-only deletions; exclude non-blocking `INFORM` from `pending_gates` | Keep strict `removed > 0` on mixed diffs; defer `INFORM` fix | A mixed diff that quietly deletes 5 lines of assertions while adding 10 lines of production code will not trigger `TEST_SUITE_MODIFIED` (mitigated by `ZERO_TESTS_DETECTED` and red-team review) |
