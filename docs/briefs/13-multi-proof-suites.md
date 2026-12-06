# Requirements Brief: 13 — Multi-Proof Evidence & Proof Suites

**Status:** LOCKED  
**Slice:** `13-multi-proof-suites`  
**Architecture Reference:** `docs/BLUEPRINT.md`, `docs/DOGFOOD_GUIDELINE.md`

---

## 1. Problem & Success Criteria

Dogfooding `arlog v1.1.2` across two real repositories (111 events) revealed three structural P0 verification and report-scaling gaps: (1) 72% of completed tasks required running 3–6 sequential quality-gate commands (`cargo fmt`, `cargo clippy`, `cargo test`, etc.), yet completion evidence only supports a single proof sequence number and `arlog` provides no declarative multi-step proof suite runner; (2) passing (`GREEN`) proof output accounts for 76–84% of all ledger bytes and bloats `arlog report` past 4,000 lines for 84 events because full 16 KiB snippets are stored and rendered inline identically for passing and failing proofs; (3) `Proof` events record no execution duration (`duration_ms`) and no cryptographic digest/size provenance when output is truncated or compacted.

Success is observable when human operators can declare named, zero-shell sequential `proof_suites` in workspace configuration and execute them fail-fast via both CLI and MCP (recording individual OS-verified `Proof` events per step), agents can cite multiple passing OS-verified proofs atomically via `proof_set` completion evidence with anti-stale protection, `Proof` events record monotonic execution duration and optional truncation provenance (`output_bytes` + BLAKE3 digest) with configurable `green_output_max_bytes` compaction, `arlog report` folds passing `GREEN` proof output inside collapsible `<details>` blocks by default while keeping `RED` failures expanded inline (with `--summary`/`--no-proof-output` and `--expand-proofs` overrides), and existing v1 ledgers verify and replay with 100% hash-chain backward compatibility.

## 2. Explicit Non-Goals

- Shell wrapper execution (`sh`, `bash`, pipes, subshells, globbing) inside `proof_suites` — strictly forbidden; every suite step executes a direct argv vector subject to the workspace allowlist.
- Parallel or DAG step execution inside a proof suite — v1 suites execute deterministically in strict sequential fail-fast order.
- Task lifecycle additions (`CANCELLED` status, linking `rationale` to `task`, `git_head` provenance, `goal --clear`) — deferred to Slice 14.
- Interactive allowlist CLI helpers, `init --preset`, `session new` rollover, or `tail` filtering / `stats` — deferred to Slices 15–16.
- Breaking changes to existing v1 `events.jsonl` BLAKE3 event hashes, legacy `state.json` snapshots, or existing `arlog_run_proof` MCP schema.

## 3. Actors & Trust Model

- **Tier-2 Human Operator:** Authors `.arlog/config.json` (`allowlist`, `proof_suites`, `green_output_max_bytes`), executes `arlog prove --suite <NAME>`, and inspects `arlog report` (default folded, `--summary`, or `--expand-proofs`).
- **Tier-1 AI Agent (MCP):** Invokes `arlog_run_proof_suite` to run pre-approved suites and submits `arlog_append_event` (`state_update`, `COMPLETED`) citing `proof_set` evidence; cannot define or modify `proof_suites`, cannot bypass `allowlist`, and cannot forge `verified_by_os` or proof sequence numbers.
- **Untrusted Inputs:** Child process stdout/stderr, suite names from CLI/MCP callers, and `proof_set` sequence lists are untrusted; all process output passes through bounded draining, secret redaction, and Markdown/YAML/terminal anti-spoofing sanitization.

## 4. Core Invariants & Hard Bounds

1. **Zero-Shell Defense-in-Depth for Proof Suites:** Every step in `proof_suites` must forbid all 17 shell/command wrappers at configuration validation time AND still match the workspace `allowlist` at execution time. Denied steps fail fast and emit a rate-limited `ALLOWLIST_DENIED` security audit event.
2. **Proof Suite Structural Bounds:** At most `32` named suites per configuration; suite names must be valid non-empty identifiers (`<= 128` bytes, no whitespace or control characters); each suite contains `1..=32` steps; each step allows at most `128` arguments (`<= 4,096` bytes each, `<= 32,768` bytes combined) and an optional timeout in `1..=3,600` seconds.
3. **Sequential Fail-Fast Execution Outside Write Lock:** Each suite step runs its OS child process strictly outside the workspace write lock and commits its own OS-verified `Proof` event immediately upon completion. Execution stops immediately on the first `RED` (non-zero exit) step, timeout, allowlist denial, or execution failure.
4. **Multi-Proof Completion Evidence Bounds & Anti-Stale Invariant:** `proof_set` completion evidence requires `1..=32` unique sequence numbers, each `>= 1` and strictly less than the completion event sequence number. Every referenced sequence must resolve to a prior `OS-VERIFIED` `GREEN` (`exit_code == 0`) `Proof` event for the exact same task, the maximum sequence in the set must equal the task's latest proof sequence, and no sequence in the set may predate the task's most recent failed (`RED`) proof.
5. **Asymmetric `GREEN` Compaction & Provenance Bounds:** Child output draining retains the existing `64 MiB` flood ceiling and `16,384`-byte capture budget during execution so `RED` failures always retain full diagnostics. Optional `green_output_max_bytes` accepts either `0` (omit `GREEN` snippet text) or `256..=16,384` bytes (`1..255` and `> 16,384` rejected). Whenever a proof snippet is truncated or `GREEN`-compacted, the `Proof` event records exact raw `output_bytes` and a 64-character lowercase hex BLAKE3 digest (`output_blake3`).
6. **Monotonic Duration & v1 Hash-Chain Compatibility:** Every newly executed OS proof records monotonic `duration_ms`. All newly added `Proof` fields (`duration_ms`, `output_bytes`, `output_blake3`) are omitted during serialization when absent so legacy v1 `Proof` events deserialize and verify with identical canonical BLAKE3 hashes.
7. **Readable Report Modes:** Default Markdown report folds non-empty `GREEN` proof snippets inside `<details><summary>Output (N lines, M bytes)</summary>...</details>` while keeping `RED` failures expanded inline. `--summary` (alias `--no-proof-output`) omits proof snippets while keeping metadata, duration, and truncation provenance; `--expand-proofs` renders all proof snippets inline and conflicts with `--summary`.

## 5. Failure & Edge-Case Policy

- **Unknown suite name or invalid suite config:** Unknown suite name rejects with usage/validation error (`exit 2` in CLI, structured tool error in MCP) without running any command. Invalid `config.json` (shell wrapper in suite, empty suite, `green_output_max_bytes` in `1..255` or `> 16,384`, oversized args) fails closed on load and MCP hot-reload.
- **Mid-suite failure (`RED`, timeout, allowlist denial):** Prior passing steps remain durably recorded in the hash-chained ledger; execution halts immediately without running subsequent steps. CLI returns `exit 3` on `RED` (`exit 0` with `--allow-red`) and `exit 1` on allowlist denial, timeout, or spawn failure.
- **Invalid `proof_set` evidence:** Empty set, >32 entries, duplicate seqs, forward/self seq, non-proof event, unverified/RED proof, cross-task proof, missing latest proof, or proof predating a task's latest failed proof all reject with `InvalidCompletionEvidence` before writing any event.
- **CLI flag conflicts:** Specifying both `--suite` and `-- <CMD>` (or neither) on `arlog prove`, or both `--summary` and `--expand-proofs` on `arlog report`, fails immediately with usage error (`exit 2`).
- **Halted branch:** `run_proof_suite` fails fast in read-only pre-flight without spawning any child process or mutating the ledger.

## 6. Open Risks / Deferred Decisions

- Separate suite-only allowlist bypass (allowing a suite step without a matching `allowlist` entry) — `REJECTED` for Slice 13 to preserve a single deny-by-default allowlist authority; revisit only if human ergonomics require it later.
- External `../web-rust/.arlog` regression corpus may not be co-located on every developer machine — `ACCEPTED` (verify v1 hash-chain and snapshot compatibility via committed synthetic v1 fixtures in `tests/`).

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Suite authorization model** | Validate suite steps in `Config::validate` AND still enforce `allowlist` at runtime | Let `proof_suites` bypass `allowlist` | Operators must list allowed programs/prefixes in `allowlist` in addition to declaring suites, preserving single-policy defense-in-depth |
| **Suite MCP surface** | Dedicated `arlog_run_proof_suite` tool returning `proof_seqs` and per-step events | Overload `arlog_run_proof` with mutually exclusive `program`/`suite` fields | One additional tool in `tools/list`, in exchange for zero breaking changes to `arlog_run_proof` schema and crisp structured suite responses |
| **Anti-stale `proof_set` rule** | Require `max(seqs) == latest_proof_seq` AND every `seq > last_failed_proof_seq` | Allow any historical `GREEN` proof for the task; or require contiguous seqs | After a mid-suite failure, earlier passing steps must be re-run before citing them in a `proof_set`, preventing stale pre-fix proofs from certifying post-fix code |
| **v1 hash compatibility for new `Proof` fields** | Store `duration_ms`, `output_bytes`, `output_blake3` as optional fields omitted when absent | Always serialize `duration_ms: 0` on deserialized v1 events | Slightly more optional handling in projectors/consumers, in exchange for 100% lossless BLAKE3 hash verification of all existing v1 ledgers |
| **Default Markdown report proof rendering** | Fold `GREEN` proof outputs in `<details>` by default; keep `RED` inline; add `--summary` and `--expand-proofs` | Keep all `GREEN` outputs expanded inline by default | Callers expecting raw unwrapped `GREEN` code blocks in `arlog report` must pass `--expand-proofs`, in exchange for immediately readable default reports |
