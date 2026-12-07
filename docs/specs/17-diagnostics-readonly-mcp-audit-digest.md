# Technical Spec: 17 — Diagnostics, Read-Only MCP & Cross-Model Audit Digest

## 1. Metadata & Ownership Mode

- **Status:** `LOCKED` (human operator approved all brief trade-offs and authorized full-auto execution)
- **Slice:** `17-diagnostics-readonly-mcp-audit-digest`
- **Owner Mode:** `agent-delegated`
- **Linked Requirements Brief:** `docs/briefs/17-diagnostics-readonly-mcp-audit-digest.md`
- **Target Paths:**
  - `src/error.rs`
  - `src/core/domain/bounds.rs`
  - `src/core/ports/outbound.rs`
  - `src/core/services/{diagnostics.rs,query.rs,mod.rs}`
  - `src/adapters/outbound/filestore/{mod.rs,recovery.rs}`
  - `src/adapters/inbound/cli/{args.rs,mod.rs,handlers.rs,stats.rs}`
  - `src/adapters/inbound/mcp/{mod.rs,protocol.rs,server.rs,tools.rs}`
  - `skills/arlog-ops/SKILL.md`
  - `tests/diagnostics_readonly_audit.rs` (new integration test suite)

---

## 2. Scope & Explicit Non-Goals

**In Scope:**
1. Pure, read-only shared core analyzer (`src/core/services/diagnostics.rs`) implementing event filtering, ledger statistics, deterministic risk-flag evaluation & char-budgeted JSON audit digest generation, UTF-8-safe byte-ranged proof snippet slicing, and RFC-4180 CSV export with OWASP formula-injection neutralization.
2. Read-only `FileStore::read_branch_for_audit` (overriding default `LedgerStore::read_branch_for_audit`) that fails closed on unparseable/corrupt JSONL while passing intact JSONL events with potential hash mismatches to the core analyzer for inline BLAKE3 diagnosis.
3. CLI `arlog tail` filters (`--type`, `--task`, `--actor`, `--stage`) applied post-filter across branch history and `--follow`, plus `--csv` export (mutually exclusive with `--json`).
4. CLI `arlog stats [--json]` read-only telemetry (event counts & serialized byte share by type, task/proof rates, stale open tasks, handoff budget utilization, and `session.md` freshness).
5. `arlog mcp --read-only` omitting all 5 mutating/executing tools from `tools/list`, hard-rejecting direct calls with `READ_ONLY_MODE`, allowing in-memory `arlog_get_branch_state(switch: true)`, and failing fast on `--default-actor` / `--model-id`.
6. MCP tools `arlog_get_audit_digest` and `arlog_get_proof_detail` exposed in both read-write and `--read-only` MCP modes.

**Explicit Non-Goals:**
- Live `git` subprocess probing during `arlog_get_audit_digest` or `arlog stats`.
- External raw proof output blob storage beyond persisted `output_snippet` + provenance fields.
- Cross-session aggregation across historical `.arlog/sessions/*` directories.
- Adding crates to `Cargo.toml` (zero new dependencies) or breaking existing `QueryPort` / JSON / YAML / Markdown outputs.

---

## 3. Public Contracts & Constants

### 3.1 Compile-Time Bounds (`src/core/domain/bounds.rs`)
- `DEFAULT_AUDIT_DIGEST_MAX_CHARS: usize = 8_192`
- `MIN_AUDIT_DIGEST_MAX_CHARS: usize = 512`
- `MAX_AUDIT_DIGEST_MAX_CHARS: usize = 16_384`
- `MAX_AUDIT_DIGEST_BYTES: usize = 32_768`
- `DEFAULT_PROOF_DETAIL_MAX_BYTES: usize = 4_096`
- `MIN_PROOF_DETAIL_MAX_BYTES: usize = 1`
- `MAX_PROOF_DETAIL_MAX_BYTES: usize = MAX_PROOF_OUTPUT_BYTES` (`16_384`)
- `AUDIT_HIGH_RETRY_THRESHOLD: u32 = 3`
- `AUDIT_STALE_TASK_EVENT_LAG: u64 = 10`
- `MAX_TAIL_TYPE_FILTERS: usize = 9`

### 3.2 Error Taxonomy (`src/error.rs` & `src/adapters/inbound/mcp/protocol.rs`)
- Add `ArlogError::ReadOnlyMode { action: String }` (`"operation `{action}` is disabled in read-only mode"`).
- Add `McpToolErrorCode::ReadOnlyMode` (`"READ_ONLY_MODE"`) with bounded remediation (`<= 256 B`):
  `"Server started with --read-only; restart without --read-only to perform write or proof operations."`

### 3.3 Outbound Port Extension (`src/core/ports/outbound.rs`)
- Add default method to `LedgerStore`:
  ```rust
  fn read_branch_for_audit(&self, branch: &str) -> Result<(SessionState, Vec<Event>), ArlogError> {
      Ok((self.load_state(branch)?, self.read_all(branch)?))
  }
  ```
  Forward in `&'static T` and `Arc<T>` impls. `FileStore` overrides it under shared `LOCK_SH` to load `meta.json` + `state.json` and parse full ancestry JSONL with `verify_hashes = false` (still failing closed on `CorruptLedger`, invalid JSON, envelope errors, sequence gaps, missing segments, or fork cycles).

### 3.4 Shared Core Analyzer (`src/core/services/diagnostics.rs` — Pure Core, Zero I/O)
- `EventKind` enum (9 variants matching `EventDetail` snake_case) with `from_str_name`, `as_str`, `of_detail`, `ALL`.
- `EventFilter { types: Vec<EventKind>, task: Option<String>, actor: Option<String>, stage: Option<ProofStage> }` with `validate(&self)`, `matches(&self, event: &Event) -> bool`, `is_empty(&self) -> bool`.
- `filter_recent_events<'a>(events: &'a [Event], filter: &EventFilter, limit: usize, since_seq: Option<u64>) -> Result<Vec<&'a Event>, ArlogError>`
- `neutralize_spreadsheet_cell(input: &str) -> String`, `format_csv_field(cell: &str) -> String`, `TAIL_CSV_HEADER: &str`, `format_event_csv_row(event: &Event, formatted_ts: &str) -> String`.
- `LedgerStats` + `compute_ledger_stats(state: &SessionState, events: &[Event], handoff_bytes: usize, handoff_max_bytes: usize, session_md_last_seq: Option<u64>) -> LedgerStats`.
- `RiskSeverity` (`Critical`, `High`, `Medium`, `Low`), `RiskFlagCode` (15 variants matching Brief 17 §4.5), `AuditRiskFlag`, `AuditDigestRequest { task: Option<String>, since_seq: Option<u64>, max_chars: usize }`, `AuditDigest`, `AuditDigestOutput { digest: AuditDigest, serialized_json: String }`, `build_audit_digest<H: Hasher>(state: &SessionState, events: &[Event], hasher: &H, req: &AuditDigestRequest) -> Result<AuditDigestOutput, ArlogError>`.
- `ProofDetailRequest { seq: u64, offset: usize, max_bytes: usize }`, `ProofDetail`, `extract_proof_detail(branch: &str, events: &[Event], req: &ProofDetailRequest) -> Result<ProofDetail, ArlogError>`.

### 3.5 Core Query Service Extensions (`src/core/services/query.rs`)
Inherent methods on `QueryService<S, H, P>` (preserving `QueryPort` untouched):
- `get_filtered_events(&self, branch: &str, filter: &EventFilter, limit: usize, since_seq: Option<u64>) -> Result<Vec<Event>, ArlogError>`
- `get_ledger_stats(&self, branch: &str, session_md_last_seq: Option<u64>) -> Result<LedgerStats, ArlogError>`
- `get_audit_digest(&self, branch: &str, req: &AuditDigestRequest) -> Result<AuditDigestOutput, ArlogError>`
- `get_proof_detail(&self, branch: &str, req: &ProofDetailRequest) -> Result<ProofDetail, ArlogError>`

### 3.6 CLI & MCP Surface (`src/adapters/inbound/`)
- `arlog tail [-n <1..=1000>] [--since-seq <SEQ>] [-f] [--poll-ms <50..=5000>] [--type <KIND>]... [--task <TASK>] [--actor <ACTOR>] [--stage <red|green>] [--json | --csv]`
- `arlog stats [--json]`
- `arlog mcp [--read-only] [--default-actor <NAME>] [--model-id <NAME>]` (`--read-only` conflicts with `--default-actor` and `--model-id`; ignores ambient `ARLOG_ACTOR` / `ARLOG_MODEL_ID` when `--read-only` is active).
- MCP tools added:
  - `arlog_get_audit_digest`: `{ branch?, task?, since_seq?, max_chars? (512..=16384, default 8192) }`
  - `arlog_get_proof_detail`: `{ branch?, seq (>= 1), offset? (>= 0, default 0), max_bytes? (1..=16384, default 4096) }`
- Read-only MCP `tools/list` exposes strictly the 6 read tools (`arlog_get_state`, `arlog_get_recent_events`, `arlog_verify_chain`, `arlog_get_branch_state`, `arlog_get_audit_digest`, `arlog_get_proof_detail`); direct `tools/call` on any of the 5 mutating tools returns `READ_ONLY_MODE`.

---

## 4. Data Layout & Execution Mechanics

1. **Inline Chain Check & Audit Risk Evaluation:**
   - `build_audit_digest` runs `verify_event_chain(&state.branch, events, hasher)`. Any `Err` sets `chain_verified = false`, `chain_error = Some(...)`, and emits `CRITICAL: CHAIN_INTEGRITY_FAILED`. `state.halted == true` emits `CRITICAL: BRANCH_HALTED`. `integrity_ok = !state.halted && chain_verified`.
   - Scoped events are filtered by optional `task` (matching `event_task_name(&ev.detail) == Some(task)`) and `since_seq` (`ev.seq > since_seq`).
   - Deterministic eviction loop on `serde_json::to_string(&digest)` until `json.chars().count() <= req.max_chars && json.len() <= MAX_AUDIT_DIGEST_BYTES`:
     1. Drop oldest/trailing `recent_events` (`omitted_events += 1`).
     2. Drop lowest-priority `tasks` (`omitted_tasks += 1`).
     3. Drop `LOW`, then `MEDIUM` `risk_flags` (`omitted_flags += 1`).
     4. Never drop `CRITICAL`/`HIGH` flags; if still over cap, progressively shorten `detail` strings of flags / `chain_error` / `halt_reason` cleanly on UTF-8 boundaries until strictly within budget.
2. **UTF-8-Safe Proof Slicing:**
   - `captured_bytes = output_snippet.len()`.
   - If `offset >= captured_bytes`: return empty `content: ""`, `offset: captured_bytes`, `returned_bytes: 0`, `has_more: false`, `next_offset: captured_bytes`.
   - Otherwise advance `start` to next char boundary (`<= captured_bytes`), set `end = start.saturating_add(max_bytes).min(captured_bytes)` stepping backward to a char boundary. If `start < captured_bytes && end == start` (`max_bytes` smaller than next multi-byte UTF-8 char), return `InvalidInput { field: "max_bytes", reason: "too small to fit next UTF-8 character" }`.
   - `truncated_at_capture = output_bytes.is_some_and(|b| b > captured_bytes as u64)`.
3. **CSV Formula-Injection Neutralization:**
   - Detect formula trigger both **before** stripping BiDi/control characters (skipping leading ASCII spaces, checking `=` | `+` | `-` | `@` | `\t` | `\r`) and **after** stripping BiDi/control characters (collapsing `\r`/`\n`/`\t` to ASCII space and dropping other control/BiDi/BOM chars, checking leading non-space `=` | `+` | `-` | `@`).
   - If triggered, prepend `'`. Quote with RFC-4180 `"` (doubling embedded `"`) whenever the resulting cell contains `,`, `"`, `\n`, or `\r`.
4. **Tail Follow Filtering:**
   - Initial query fetches up to `args.limit` matching events via `get_filtered_events` and advances `last_seen_seq` to the max event seq on the branch (or last polled batch max seq) so follow polling never stalls on skipped non-matching events while sleeping lock-free.

---

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Corrupt JSONL line in `events.jsonl` | `scan_segment` in `FileStore` | Fail closed with `CorruptLedger` (CLI exit `3`, MCP `CORRUPT_LEDGER`) across `tail`, `stats`, `audit_digest`, `proof_detail` | Bounded single segment line (`64 KiB`) |
| Tampered event BLAKE3 hash (valid JSONL) | `verify_event_chain` in `build_audit_digest`; `read_full_chain` in `tail`/`proof_detail` | `audit_digest` returns `integrity_ok: false` + `CRITICAL: CHAIN_INTEGRITY_FAILED`; `tail`/`proof_detail` fail closed with `HashChainMismatch` (`exit 3`) | Single branch linear scan |
| Halted branch (`state.halted == true`) | `state.halted` check | `audit_digest` returns `integrity_ok: false` + `CRITICAL: BRANCH_HALTED`; `stats` shows `halted: true`; zero writes | Single branch read |
| Direct MCP call to mutating tool under `--read-only` | `read_only` guard before payload dispatch | Reject immediately with `READ_ONLY_MODE` + remediation; zero locks, zero FS writes | `O(1)` |
| `arlog mcp --read-only --default-actor foo` | Clap `conflicts_with` + server config validation | Fail fast with `EXIT_USAGE` (`2`), 0 bytes on stdout | `O(1)` |
| Formula payload (`=CMD()`, `\t+1+1`, `\u{FEFF}-2+3`, `@SUM`) in `tail --csv` | Pre- & post-strip trigger check in `neutralize_spreadsheet_cell` | Prefix `'` and RFC-4180 quote; BiDi/control chars stripped | `O(cell_len)` |
| `arlog_get_proof_detail` with non-proof `seq`, `seq=0`, huge `max_bytes`, or mid-UTF8 `offset` | Bounds + variant + char-boundary checks | Non-proof/`seq=0`/`max_bytes>16384` -> `InvalidInput`; missing `seq` -> `EventNotFound`; mid-UTF8 `offset` snaps forward cleanly; `offset>=len` returns empty slice | `<= 16 KiB` slice |
| `arlog_get_audit_digest` with `max_chars < 512` or `> 16384` | Pre-check in `build_audit_digest` | Reject with `InvalidInput` before digest allocation | `O(1)` |
| Huge branch + `max_chars = 512` in `audit_digest` | Deterministic eviction loop | Output strictly `<= 512` chars & `<= 32,768 B`, `truncated: true`, `CRITICAL`/`HIGH` flags preserved | `<= 32 KiB` |
| Broken pipe on `arlog tail` / `arlog stats` | `ErrorKind::BrokenPipe` check | Exit cleanly with `EXIT_OK` (`0`) | `O(1)` |

---

## 6. Falsifiable Acceptance Oracles

1. **O1 (Filtered `arlog tail` & `--follow` parity):** Branch with mixed event types, tasks, actors, and `RED`/`GREEN` proofs -> `arlog tail --type rationale,proof --task t1 --actor a1 --stage green -n 2` returns strictly the last 2 matching events in chronological order (not pre-truncated to raw last 2); unknown `--type`/`--stage` exits `2`; zero matches exits `0`.
2. **O2 (`arlog tail --csv` & Formula-Injection Hygiene):** Events containing `=CMD|'/C calc'!A0`, `+1+1`, `-2+3`, `@SUM(A1:A2)`, `\t=1+1`, `\u{FEFF}=1+1`, commas, and double quotes -> `arlog tail --csv` emits valid RFC-4180 header + rows where every dangerous cell is prefixed with `'` and BiDi/control chars are stripped; `--csv --json` fails with exit `2`.
3. **O3 (`arlog stats` text & `--json`):** Multi-event branch with `COMPLETED`, `RED` proofs, stale open task (`>= 10` events idle), and stale `session.md` -> `arlog stats --json` reports exact counts/byte shares summing to total bytes, accurate completion/failure rates, stale task list, exact handoff bytes / `16384` utilization, and `session_md.stale == true`; zero disk mutations.
4. **O4 (`arlog mcp --read-only` isolation):**
   - `arlog mcp --read-only --default-actor bot` exits `2` with 0 stdout bytes.
   - `tools/list` under `--read-only` returns strictly the 6 read-only tools (0 mutating tools).
   - Calling each of the 5 mutating tools directly returns `isError: true` with `code: "READ_ONLY_MODE"` and remediation, with `.arlog/` unchanged.
   - `arlog_get_branch_state(switch: true)` succeeds in-memory without mutating `.arlog/HEAD`.
5. **O5 (`arlog_get_audit_digest` risk flags & budget enforcement):**
   - Branch containing waiver completion, `RED` proof loop (`>= 3`), dirty-tree proof, non-git proof, unverified/mutated/truncated metadata, unresolved blocking gate, security alert, stale open task, and missing rationale -> digest detects every corresponding flag ordered `CRITICAL -> HIGH -> MEDIUM -> LOW` with `integrity_ok: true`.
   - Calling with `max_chars: 512` returns valid JSON strictly `<= 512` chars and `<= 32,768 B` with `truncated: true` while retaining `CRITICAL`/`HIGH` flags.
   - Calling with `max_chars: 511` or `16385` fails with `INVALID_INPUT`.
6. **O6 (`arlog_get_audit_digest` halted & tampered-hash resilience + corrupt JSONL fail-closed):**
   - Branch with valid JSONL and a tampered `hash` -> `arlog_get_audit_digest` returns `integrity_ok: false`, `chain_verified: false`, `CRITICAL: CHAIN_INTEGRITY_FAILED`; `arlog_get_proof_detail` fails with `HASH_CHAIN_MISMATCH`.
   - Halted branch -> `arlog_get_audit_digest` returns `integrity_ok: false`, `halted: true`, `CRITICAL: BRANCH_HALTED`.
   - Malformed mid-log JSONL line -> `audit_digest`, `stats`, `tail`, and `proof_detail` all fail closed with `CORRUPT_LEDGER` / exit `3`.
7. **O7 (`arlog_get_proof_detail` UTF-8-safe byte-ranged pagination):**
   - Proof containing multi-byte UTF-8 (`日本語🚀`) > 64 bytes -> paginating with `max_bytes: 16` via `offset = prev.next_offset` reconstructs the exact persisted `output_snippet` byte-for-byte with zero split codepoints and accurate `captured_bytes`, `original_output_bytes`, `output_blake3`, `truncated_at_capture`, `has_more`.
   - `offset >= captured_bytes` returns empty string (`has_more: false`); non-proof `seq` returns `INVALID_INPUT`; missing `seq` returns `EVENT_NOT_FOUND`; `max_bytes: 1` at a 4-byte emoji returns `INVALID_INPUT`.
8. **O8 (Hexagonal purity, zero `unsafe`, zero new crates):** `src/core/` has zero forbidden imports, `#![forbid(unsafe_code)]`, `Cargo.toml` unchanged, full `cargo fmt --check`, `cargo clippy -D warnings`, and `cargo test --all-targets` pass.
