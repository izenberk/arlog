# Requirements Brief: 17 — Diagnostics, Read-Only MCP & Cross-Model Audit Digest

**Status:** LOCKED  
**Slice:** `17-diagnostics-readonly-mcp-audit-digest`  
**Architecture Reference:** `docs/BLUEPRINT.md`, `docs/DOGFOOD_GUIDELINE.md`, `docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`

---

## 1. Problem & Success Criteria

As `arlog` ledgers grow across multi-day engineering slices, operators and auditing agents lack fast, bounded, read-only diagnostics: skimming architectural history in `arlog tail` is buried under passing proof noise; inspecting ledger byte share, task health, and handoff budget utilization requires ad-hoc scripts; cross-model reviewers (such as `redteam-review`) lack a strictly read-only MCP posture and must pull verbose raw event streams instead of a compact risk-flagged audit digest with targeted byte-ranged proof drill-down; and spreadsheet-ready tabular exports need formula-injection neutralization without corrupting existing JSON, YAML, or Markdown outputs.

Success is observable when one shared, pure, read-only core analyzer powers: (1) filtered `arlog tail` (`--type`, `--task`, `--actor`, `--stage`) with both streaming `--follow` and zero-dependency RFC-4180 `--csv` export protected by OWASP formula-injection hygiene; (2) read-only `arlog stats` reporting event counts/byte share by type, task completion/failure rates, stale open tasks, handoff byte budget utilization, and `session.md` freshness (human-readable text and `--json`); (3) `arlog mcp --read-only` hiding and hard-rejecting all mutating/executing tools with zero write locks or disk writes; (4) `arlog_get_audit_digest` returning deterministic, budget-bounded JSON risk flags, integrity verification status, and task/event summaries for cross-model review; and (5) `arlog_get_proof_detail` returning UTF-8-safe byte-ranged slices over persisted proof output snippets with full capture provenance—all with zero new crates, `#![forbid(unsafe_code)]`, hexagonal core purity, and 100% v1 ledger backward compatibility.

## 2. Explicit Non-Goals

- Live `git` subprocess probing during `arlog_get_audit_digest` or `arlog stats` (stale-proof enforcement remains on the write path; read diagnostics stay strictly ledger-only and deterministic).
- External raw proof output blob storage beyond the already-persisted `output_snippet` and provenance fields (`output_bytes`, `output_blake3`).
- Cross-session aggregation across historical directories under `.arlog/sessions/` (single active session/branch per call).
- Modifying existing JSON, compact YAML handoff, or Markdown bullet report formats with spreadsheet formula quoting.
- Adding network sync, async runtimes, parallel `LedgerEntryV2` schemas, or new crates to `Cargo.toml`.

## 3. Actors & Trust Model

- **Read-Only Auditing Agent (MCP `--read-only`):** An untrusted or semi-trusted reviewer (including a second model running `redteam-review`). Allowed to read state, verify chains, switch its own in-memory active branch view, request audit digests, and drill down into proof snippets; strictly barred from appending events, running OS proofs, submitting human requests, recording decisions, acquiring write locks, or mutating any file under `.arlog/`.
- **Standard Tier-1 AI Agent (MCP read-write):** Also gains read-only `arlog_get_audit_digest` and `arlog_get_proof_detail` tools alongside existing Tier-1 tools.
- **Human Operator / Automation (CLI):** Runs `arlog tail` (with filters, `--json`, `--csv`, or `--follow`), `arlog stats [--json]`, and `arlog mcp --read-only`.
- **Ledger Event Content (Untrusted Display Input):** Event text fields may contain terminal escape sequences, control characters, BiDi overrides, Markdown breakers, or spreadsheet formula prefixes (`=`, `+`, `-`, `@`, leading tab/CR). All tabular CSV exports neutralize formula payloads before emission while preserving plain-text, JSON, and YAML fidelity.

## 4. Core Invariants & Hard Bounds

1. **Single Shared Pure Core Analyzer (Hexagonal Purity):** All filtering predicates, ledger statistics, deterministic risk-flag evaluation, digest budgeting, proof-snippet slicing, and formula-injection neutralization live in `src/core/` with zero filesystem, process, network, or adapter imports.
2. **Zero-Mutation Read-Only Posture:** `arlog stats`, `arlog tail`, `arlog_get_audit_digest`, `arlog_get_proof_detail`, and `arlog mcp --read-only` never acquire exclusive write locks, never modify `.arlog/`, and never spawn child processes.
3. **Read-Only MCP Enforcement:** Under `arlog mcp --read-only`, `tools/list` exposes strictly the 6 read-only tools (`arlog_get_state`, `arlog_get_recent_events`, `arlog_verify_chain`, `arlog_get_branch_state`, `arlog_get_audit_digest`, `arlog_get_proof_detail`) and omits all 5 mutating/executing tools. Direct `tools/call` requests targeting any mutating tool fail closed with a structured read-only error and remediation hint. In-memory `arlog_get_branch_state` with `switch: true` remains permitted because `.arlog/HEAD` is untouched.
4. **Post-Filter Tail Semantics:** `arlog tail` filters (`--type`, `--task`, `--actor`, `--stage`) combine via logical AND. Limit `-n` returns up to `N` *matching* events across the branch (preserving chronological order), and `-f/--follow` applies the exact same filter predicate on each poll batch without holding locks while sleeping. `--stage` matches only `Proof` events with the requested stage.
5. **Deterministic Audit Digest & Eviction Priority:** `arlog_get_audit_digest` runs inline BLAKE3 chain verification over the branch and evaluates a finite, deterministic severity-ordered risk flag catalog (`CRITICAL`: `BRANCH_HALTED`, `CHAIN_INTEGRITY_FAILED`, `UNVERIFIED_PROOF`; `HIGH`: `WAIVER_COMPLETION`, `PROOF_MUTATED_WORKSPACE`, `PROOF_DIGEST_TRUNCATED`, `UNRESOLVED_BLOCKING_GATE`, `SECURITY_ALERT`; `MEDIUM`: `FAILED_PROOF_UNRECOVERED`, `HIGH_RETRY_LOOP` at `>= 3` `RED` proofs, `PROOF_DIRTY_TREE`, `PROOF_NON_GIT`, `STALE_OPEN_TASK` with no task activity in the last `>= 10` branch events; `LOW`: `MISSING_TASK_RATIONALE`, `SINGLE_IDENTITY_EXECUTION`). Header, integrity status, and `CRITICAL`/`HIGH` flags are never evicted when enforcing the character budget; lower-severity details, task rollups, and event references trim deterministically with explicit `truncated` and `omitted_*` counters.
6. **UTF-8-Safe Proof Drill-Down:** `arlog_get_proof_detail` slices only the persisted `output_snippet` of a specific `Proof` sequence number on valid UTF-8 character boundaries (never splitting a multi-byte codepoint and never panicking), always returning capture provenance (`captured_bytes`, `original_output_bytes`, `output_blake3`, `truncated_at_capture`, `offset`, `returned_bytes`, `has_more`, `next_offset`).
7. **RFC-4180 CSV & Formula-Injection Hygiene:** `arlog tail --csv` emits RFC-4180 quoted rows with a fixed header and neutralizes any cell whose content (ignoring leading ASCII spaces) starts with `=`, `+`, `-`, `@`, `\t`, or `\r` by prefixing a single apostrophe (`'`) while stripping control/BiDi characters.
8. **Hard Resource Bounds:**
   - `arlog tail`: `--limit` `1..=1,000` (default `20`), `--poll-ms` `50..=5,000`, filter values `1..=128` bytes, `--type` accepts 1 to 9 distinct valid event types.
   - `arlog_get_audit_digest`: `max_chars` default `8,192`, min `512`, max `16,384` UTF-8 characters (serialized output strictly `<= 32,768` UTF-8 bytes); optional `task` `1..=128` bytes; optional `since_seq` `>= 0`.
   - `arlog_get_proof_detail`: `seq` `>= 1`; `offset` `>= 0`; `max_bytes` default `4,096`, min `1`, max `16,384` UTF-8 bytes.
   - `arlog stats`: single-pass `O(N)` memory-bounded aggregation over branch events; reports handoff utilization against the `16,384`-byte ceiling.

## 5. Failure & Edge-Case Policy

- **Corrupt JSONL lines in `events.jsonl`:** Fail closed with `CorruptLedger` (CLI exit code `3`; structured MCP integrity error) across `tail`, `stats`, `audit_digest`, and `proof_detail`—never silently skip damaged lines.
- **Halted branch or BLAKE3 chain mismatch:** `arlog_get_audit_digest` still returns a bounded diagnostic JSON digest with `integrity_ok: false` and `CRITICAL` flags (`BRANCH_HALTED` and/or `CHAIN_INTEGRITY_FAILED`) so a read-only auditor immediately sees why the branch is untrusted. `arlog stats` reports `halted: true` and warns clearly; `arlog_get_proof_detail` fails closed on hash-chain/parse corruption.
- **Read-only MCP startup & dispatch faults:** Passing `--default-actor` or `--model-id` alongside `arlog mcp --read-only` fails fast at startup with CLI usage error (`exit 2`, 0 stdout bytes). Calling any mutating tool under `--read-only` returns a structured MCP tool error (`READ_ONLY_MODE`) with remediation.
- **Invalid `arlog_get_proof_detail` requests:** `seq == 0`, missing `seq`, or a `seq` pointing to a non-`Proof` event returns a typed validation/not-found error. `offset >= captured_bytes` returns an empty slice (`returned_bytes: 0`, `has_more: false`, `next_offset: captured_bytes`) rather than erroring. A mid-codepoint `offset` adjusts deterministically to the next valid UTF-8 boundary (or returns an explicit validation error — locked in `jit-spec`).
- **Invalid filters / mutually exclusive CLI flags:** Unknown `--type` or `--stage`, empty/oversized filter strings, or combining `arlog tail --json` with `--csv` fail fast with CLI usage error (`exit 2`). Zero matching events in `arlog tail` exits `0` (emitting only the CSV header under `--csv`, or nothing in text/JSON). Broken pipe on `tail`/`stats` exits cleanly with `0`.

## 6. Open Risks / Deferred Decisions

- Separate `arlog export` command or Markdown-table export mode — `DEFERRED` (covered cleanly for now by `arlog tail --csv`).
- Cross-session stats and cross-session audit digests across archived `.arlog/sessions/*` directories — `DEFERRED` to v2.0.
- Optional live-git staleness check flag inside `arlog_get_audit_digest` — `DEFERRED` (keep v1.2 digest 100% pure ledger-only).

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Audit digest data sources** | Strictly ledger-only pure core analysis with inline BLAKE3 chain verification | Invoking live `git` workspace probes during digest generation | Digest does not detect uncommitted edits made after a proof ran until a write/completion check occurs, in exchange for 100% deterministic, zero-subprocess, read-only audits |
| **Halted / chain-broken behavior in `audit_digest`** | Return `integrity_ok: false` + `CRITICAL` risk flags on valid JSONL with halt or hash mismatch; fail closed on unparseable JSONL | Return a hard error hiding all digest details on halted branches | Callers must inspect `integrity_ok` and `CRITICAL` flags rather than assuming a successful tool call implies a healthy chain, in exchange for immediate read-only root-cause visibility |
| **Proof drill-down storage** | Slice strictly over persisted `Proof.output_snippet` + provenance fields | Introduce a new raw-output artifact blob store under `.arlog/` | Output beyond write-time capture limits cannot be recovered retroactively, in exchange for zero storage schema migration, zero disk bloat, and 100% v1 ledger compatibility |
| **Formula-injection hygiene surface** | Add zero-dependency RFC-4180 `arlog tail --csv` with OWASP formula neutralization on every cell | Mutate existing JSON/YAML/Markdown reports or omit any tabular export | Adds one CLI output mode (`--csv`) to `tail`, in exchange for a concrete, verifiable spreadsheet-safe export with zero breaking changes to existing formats |
| **Read-only MCP `--default-actor` / `--model-id` & `switch`** | Fail fast on `--default-actor`/`--model-id` with `--read-only`; allow in-memory `arlog_get_branch_state(switch: true)` | Silently ignore mutating identity flags, or block in-memory branch switching | Operators cannot reuse the exact same flag string between write and read-only MCP configs without removing actor flags, in exchange for eliminating silent misconfiguration while letting auditors navigate branches cleanly |
