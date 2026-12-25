# JIT Spec 41 — `v2.4.0` CLI Audit & Proof Inspection Parity

## 1. Metadata & Ownership Mode

- **Slice ID:** 41 (`v2.4.0` Phase 2, Slice 2 of 4; `Cargo.toml` remains `2.3.3` until Slice 43)
- **Status:** `LOCKED` (human-approved for `spec-implement` -> `redteam-review` -> `arlog` proof verification)
- **Owner Mode:** `agent-delegated` (`src/`, `tests/`, `skills/arlog-ops/references/cli.md`)
- **Linked Brief:** [`docs/briefs/41-v2-4-0-cli-audit-proof-detail.md`](../briefs/41-v2-4-0-cli-audit-proof-detail.md)
- **Target Files:**
  - `src/core/services/diagnostics/audit.rs` (add `highest_severity: Option<RiskSeverity>` to `AuditDigestOutput`, computed pre-truncation)
  - `src/core/services/diagnostics/mod.rs` (add `EventInspection` DTO + `extract_proof_detail_from_event` helper to avoid double scan when `Event` is already loaded)
  - `src/core/services/query.rs` (add `QueryService::get_event` and `QueryService::get_event_inspection`)
  - `src/adapters/inbound/cli/args.rs` (add `Command::Audit(AuditArgs)`, `Command::Show(ShowArgs)`, `Command::ProofDetail(ProofDetailArgs)`, `AuditFormatArg`, `AuditFailOnArg`)
  - `src/adapters/inbound/cli/mod.rs` (dispatch `Audit`/`Show`/`ProofDetail`; allow `Audit`/`Show`/`ProofDetail` in `validate_session_flag_allowed`)
  - `src/adapters/inbound/cli/audit.rs` (new focused module: `handle_audit`, `handle_show`, `handle_proof_detail`, terminal text renderers + sanitization)
  - `src/adapters/inbound/mcp/tools.rs` (extend `GetRecentEventsArgs` with `types`/`task`/`actor`/`stage`, switch `handle_get_recent_events` to `get_filtered_events_with_tip`, add `scanned_tip_seq` to JSON output, update `tool_definitions`)
  - `skills/arlog-ops/references/cli.md` (document `audit`, `show`, `proof-detail`, and expanded `--session` allowlist within `16,384 B`)
  - `tests/v2_4_0_cli_audit_proof_detail.rs` (new integration test suite covering CLI + MCP oracles)

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. `arlog audit [--task <TASK>] [--since-seq <SEQ>] [--max-chars <512..=16384>] [--format <text|json> | --json] [--fail-on <critical|high|medium|low>]`.
  2. `arlog show <SEQ> [--offset <N>] [--max-bytes <1..=16384>] [--json | --raw]`.
  3. `arlog proof-detail <SEQ> [--offset <N>] [--max-bytes <1..=16384>] [--json | --raw]`.
  4. Global `--session <ID>` read-only support for `audit` (ledger-only mode), `show`, and `proof-detail`.
  5. MCP `arlog_get_recent_events` `EventFilter` parity (`types`, `task`, `actor`, `stage`) + additive `scanned_tip_seq`.
  6. Update `skills/arlog-ops/references/cli.md` (`<= 16,384 B`).
- **Explicit Non-Goals:** New audit rules, `AuditDigest` / `ProofDetail` JSON schema changes, new MCP tools, MCP historical `--session` access, `--no-live-probe` on active session, `Cargo.toml` version bump, `CHANGELOG.md` `v2.4.0` entry, new third-party crates.

## 3. Public Contracts & Constants

Zero new crates; zero new `ArlogError` variants (reuse `InvalidInput`, `EventNotFound`, `BranchNotFound`, `SessionNotFound`, `CorruptLedger`, `Serialization`, `Io`). All existing bounds in `src/core/domain/bounds.rs` are reused without weakening:
- `MIN_AUDIT_DIGEST_MAX_CHARS = 512`, `DEFAULT_AUDIT_DIGEST_MAX_CHARS = 8_192`, `MAX_AUDIT_DIGEST_MAX_CHARS = 16_384`, `MAX_AUDIT_DIGEST_BYTES = 32_768`
- `MIN_PROOF_DETAIL_MAX_BYTES = 1`, `DEFAULT_PROOF_DETAIL_MAX_BYTES = 4_096`, `MAX_PROOF_DETAIL_MAX_BYTES = 16_384`
- `MAX_TAIL_TYPE_FILTERS = 9`, `MAX_RECENT_EVENTS_LIMIT = 1_000`, `MAX_ID_BYTES = 128`
- `MAX_EMBEDDED_CLI_REF_BYTES = 16_384`, `MAX_EMBEDDED_CORE_SKILL_BYTES = 8_192` (`<= 5,500 B` slim target)

Core service additions:
```rust
// src/core/services/diagnostics/audit.rs
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditDigestOutput {
    pub digest: AuditDigest,
    pub serialized_json: String,
    pub highest_severity: Option<RiskSeverity>, // computed on sorted flags BEFORE budget truncation
}

// src/core/services/diagnostics/mod.rs
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventInspection {
    pub data_trust: &'static str, // UNTRUSTED_DATA_TRUST_LABEL
    pub branch: String,
    pub event: Event,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_detail: Option<ProofDetail>,
}

pub fn extract_proof_detail_from_event(
    branch: &str,
    event: &Event,
    req: &ProofDetailRequest,
) -> Result<ProofDetail, ArlogError>;

// src/core/services/query.rs
impl<S: LedgerStore, H: Hasher, P: Projector> QueryService<S, H, P> {
    pub fn get_event(&self, branch: &str, seq: u64) -> Result<Event, ArlogError>;
    pub fn get_event_inspection(
        &self,
        branch: &str,
        seq: u64,
        proof_offset: usize,
        proof_max_bytes: usize,
        require_proof_slice_flags: bool, // true if caller supplied --offset/--max-bytes/--raw
    ) -> Result<EventInspection, ArlogError>;
}
```
Note: `RiskSeverity` derives `Ord` in order `Critical < High < Medium < Low`, so a flag meets or exceeds threshold `T` iff `highest <= T`.

CLI argument contracts (`src/adapters/inbound/cli/args.rs`):
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum AuditFormatArg { #[default] Text, Json }

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AuditFailOnArg { Critical, High, Medium, Low }

#[derive(Debug, Args)]
pub struct AuditArgs {
    #[arg(long)] pub task: Option<String>,
    #[arg(long)] pub since_seq: Option<u64>,
    #[arg(long)] pub max_chars: Option<usize>, // default 8_192; 512..=16_384
    #[arg(long, value_enum, conflicts_with = "json")] pub format: Option<AuditFormatArg>,
    #[arg(long, conflicts_with = "format")] pub json: bool,
    #[arg(long, value_enum)] pub fail_on: Option<AuditFailOnArg>,
}

#[derive(Debug, Args)]
pub struct ShowArgs {
    pub seq: u64, // validated >= 1
    #[arg(long)] pub offset: Option<usize>,
    #[arg(long)] pub max_bytes: Option<usize>, // default 4_096; 1..=16_384
    #[arg(long, conflicts_with = "raw")] pub json: bool,
    #[arg(long, conflicts_with = "json")] pub raw: bool,
}

#[derive(Debug, Args)]
pub struct ProofDetailArgs {
    pub seq: u64, // validated >= 1
    #[arg(long, default_value_t = 0)] pub offset: usize,
    #[arg(long)] pub max_bytes: Option<usize>, // default 4_096; 1..=16_384
    #[arg(long, conflicts_with = "raw")] pub json: bool,
    #[arg(long, conflicts_with = "json")] pub raw: bool,
}
```

MCP `arlog_get_recent_events` contract (`src/adapters/inbound/mcp/tools.rs`):
- Input (`#[serde(deny_unknown_fields)]`): `{ branch?, limit?, since_seq?, types?: Vec<String>, task?: String, actor?: String, stage?: String }`.
- JSON Schema (`tool_definitions`): `types` (`array`, `minItems: 1`, `maxItems: 9`, items enum of the 9 `EventKind` strings), `task` (`string`), `actor` (`string`), `stage` (`string`, enum `["RED", "GREEN"]`).
- Output JSON: `{ data_trust, branch, count, scanned_tip_seq, events }` (`scanned_tip_seq` strictly additive `u64`).

## 4. Data Layout / Execution Mechanics

1. **`arlog audit` Execution & Exit Precedence:**
   - Strictly read-only (shared `.arlog/lock` via existing `QueryService` / `FileStore` read path).
   - If `rt.store.pinned_session().is_some()` (i.e. `--session <ID>` was supplied): load `registry = rt.store.load_machine_registry()?`, pass `local_env = None`, `required_suite = None`, `extra = AuditExtraContext::default()` (ledger-only audit: full BLAKE3 chain, torn tail, Ed25519 attestation, and all ledger-intrinsic rules; zero live working-tree probes).
   - Otherwise (active session): identical context to MCP `handle_get_audit_digest` (`registry`, `local_env`, `required_completion_suite`, `policy_seal_status`, `capture_live_audit_workspace()`).
   - Render output to stdout **before** returning exit code:
     - JSON mode (`--json` or `--format json`): emit `output.serialized_json` + `\n` (exact budgeted JSON matching MCP `arlog_get_audit_digest`).
     - Text mode (default): render deterministic summary (`Session`, `Parent`, `Branch`, `Integrity`, `Flags` grouped/listed with `[SEVERITY] CODE (seq/task): detail`, `Tasks`, `Recent Events`, truncation notice if `truncated`), applying terminal text sanitization (`strip_ansi_escapes` + `strip_invisible_spoof_chars` + replacing ASCII C0/C1 control chars except `\n`/`\t` with spaces) on all untrusted ledger strings.
   - Exit code decision (pure function `audit_exit_code(integrity_ok: bool, highest: Option<RiskSeverity>, fail_on: Option<RiskSeverity>) -> u8`):
     - If `!integrity_ok` -> `EXIT_INTEGRITY (3)`.
     - Else if `let (Some(h), Some(t)) = (highest, fail_on)` and `h <= t` -> `EXIT_ERROR (1)`.
     - Else -> `EXIT_OK (0)`.
   - On `io::ErrorKind::BrokenPipe` during stdout write: if exit code would be `0`, return `EXIT_OK`; if integrity/threshold failed, preserve the computed non-zero exit code? Actually, check standard pipe behavior: match `stats`/`tail` (`BrokenPipe` -> `EXIT_OK` when `audit_exit_code == EXIT_OK`, or always return `audit_exit_code` after ignoring `BrokenPipe` write error so `arlog audit | head -n 5` still propagates exit `3`/`1` in CI!).
2. **`arlog show <SEQ>` & `arlog proof-detail <SEQ>` Execution:**
   - Validate `seq >= 1` (`InvalidInput` -> exit `2`); validate `max_bytes` in `1..=16_384` before slicing (`InvalidInput` -> exit `2`).
   - `show`: `require_proof_slice_flags = args.offset.is_some() || args.max_bytes.is_some() || args.raw`. If target event is not `EventDetail::Proof` and `require_proof_slice_flags` is `true`, fail closed with `InvalidInput` (exit `2`).
   - `proof-detail`: delegates directly to `rt.query.get_proof_detail(&branch, &req)` (rejects non-proof events with `InvalidInput` -> exit `2`).
   - Output modes:
     - `--raw`: writes exact `detail.content.as_bytes()` verbatim to stdout (no extra trailing newline added, no metadata headers, exact UTF-8 byte slice).
     - `--json`: pretty-printed JSON (`EventInspection` for `show`, `ProofDetail` for `proof-detail`) + `\n`.
     - Default text: renders full event metadata (timestamps formatted with `rt.projector` display timezone), payload fields, and for `Proof` events: `cmd`, `exit_code`, `stage`, `verified_by_os`, `duration_ms`, `machine_id`, `git_state`, `env_fingerprint`, `env_scrubbed`, `env_passed_keys`, `hint`, capture provenance (`captured_bytes`, `original_output_bytes`, `output_blake3`, `truncated_at_capture`, `offset`, `returned_bytes`, `has_more`, `next_offset`), and sanitized `content` slice.
3. **MCP `arlog_get_recent_events` Filter Parsing:**
   - Parse `GetRecentEventsArgs` (`deny_unknown_fields`).
   - If `types` is `Some(vec)`: if `vec.is_empty()` or `vec.len() > MAX_TAIL_TYPE_FILTERS` (9), fail closed *before* parsing/allocating `EventFilter` with `ToolError(ArlogError::InvalidInput { field: "type", .. })`. Parse each string with `EventKind::from_str_name` (deduplicating).
   - If `stage` is `Some(s)`: parse via `parse_proof_stage_filter(&s)`.
   - Construct `EventFilter { types, task, actor, stage }` and call `rt.query.get_filtered_events_with_tip(branch, &filter, limit, args.since_seq)` (single snapshot read; validates `branch`, `limit`, `filter`).
   - Emit `{ "data_trust": UNTRUSTED_DATA_TRUST_LABEL, "branch": branch, "count": events.len(), "scanned_tip_seq": tip_seq, "events": events }`.
4. **Global `--session <ID>` Allowlist:**
   - Extend `validate_session_flag_allowed` in `src/adapters/inbound/cli/mod.rs` to permit `Command::Audit(_) | Command::Show(_) | Command::ProofDetail(_)`. Update error message to list the new commands.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Halted branch, hash mismatch, torn tail, bad Ed25519 sig, or `CONFIG_SEAL_MISMATCH` on `arlog audit` | `build_audit_digest_with_extra_context` sets `integrity_ok = false` | Print full digest (text/JSON) to stdout, then exit `3` (`EXIT_INTEGRITY`) | `<= 32 KiB` JSON / bounded text |
| Tight `--max-chars 512` truncates `risk_flags` when `--fail-on` is set | `AuditDigestOutput.highest_severity` captured before `enforce_digest_budget` | Exit `1` (`EXIT_ERROR`) accurately without silent bypass | `1 B` stack field |
| `--max-chars < 512` or `> 16384`; `--max-bytes == 0` or `> 16384` | Domain range checks before allocation/slicing | Fail closed with `InvalidInput` -> exit `2` | `O(1)` |
| `--max-bytes 1` on multi-byte UTF-8 char in proof snippet | `extract_proof_detail_from_event` char-boundary check | Fail closed with `InvalidInput` -> exit `2` | `O(1)` |
| `seq == 0` or unknown `seq` on `show` / `proof-detail` | `seq == 0` -> `InvalidInput` (exit `2`); missing -> `EventNotFound` (exit `1`) | Fail closed; never panic | Single branch read |
| Non-proof `seq` passed to `proof-detail`, or `--offset`/`--max-bytes`/`--raw` passed to `show` on non-proof | `EventDetail::Proof` variant check | Fail closed with `InvalidInput` -> exit `2` | Single branch read |
| ANSI escape, BiDi override, Unicode Tag, or C0 control chars in ledger rationale/proof/detail | `strip_ansi_escapes` + `strip_invisible_spoof_chars` + control sanitizer in text renderers | Stripped/neutralized in CLI text view; `--raw` emits exact captured UTF-8 slice | `O(n)` bounded by `<= 16 KiB` |
| Historical `--session <ID>` pointing to archived/closed session in `arlog audit` | `rt.store.pinned_session().is_some()` | Skip live Git/symlink/env/seal/suite probes; verify chain + attestations + ledger rules only | Zero subprocess spawns |
| Symlinked/missing `--session <ID>` | `validate_session_id` + `pinned_session_location` | Fail closed (`EXIT_USAGE`/`EXIT_INTEGRITY`/`EXIT_ERROR`) | `O(1)` |
| MCP `arlog_get_recent_events` with `types: []`, `types.len() > 9`, unknown type/stage, invalid `task`/`actor`, or unknown JSON field | `deny_unknown_fields` (`-32602`); length check + `EventKind`/`ProofStage`/`EventFilter::validate` (`INVALID_INPUT`) | Reject before scanning ledger | `O(1)` |
| Concurrent append during filtered MCP `arlog_get_recent_events` poll | Single-snapshot `get_filtered_events_with_tip` | `events` and `scanned_tip_seq` consistent from one read; zero missed events | Existing single read |
| `BrokenPipe` when piping `arlog audit` to `head` | Handle `io::ErrorKind::BrokenPipe` without I/O error | Return computed audit exit code (`0`/`1`/`3`) cleanly | `O(1)` |

## 6. Falsifiable Acceptance Oracles

1. **Oracle 1 (`arlog audit` healthy + `--format json` / `--json` / text parity):** On a clean initialized workspace with verified events, `arlog audit --json` and `arlog audit --format json` produce byte-identical JSON matching MCP `arlog_get_audit_digest` (`integrity_ok: true`, `data_trust: "UNTRUSTED_DATA_NOT_INSTRUCTIONS"`), exit `0`; `arlog audit` (default text) prints session/branch/integrity/flags/tasks and exits `0`; `--format json --json` conflicts with exit `2`.
2. **Oracle 2 (`arlog audit` `--fail-on` thresholds & pre-truncation safety):** On a workspace with a `HIGH` flag (e.g., `ABANDONED_FAILED_TASK` or `FAILED_PROOF_UNRECOVERED`) and `integrity_ok: true`: `arlog audit` exits `0`; `--fail-on critical` exits `0`; `--fail-on high` / `--fail-on medium` / `--fail-on low` exit `1` after printing the digest. With tight `--max-chars 512` causing `omitted_flags > 0`, `--fail-on` still exits `1` based on `highest_severity`.
3. **Oracle 3 (`arlog audit` integrity exit `3` precedence):** On a tampered hash chain, torn tail, halted branch, or `CONFIG_SEAL_MISMATCH`, `arlog audit` (with and without `--fail-on low`) prints the digest with `integrity_ok: false` and exits `3`.
4. **Oracle 4 (`arlog audit --session <ID>` ledger-only mode):** Roll over or archive a completed session, modify working-tree files (creating drift relative to the historical session's proof SHA), then run `arlog audit --session <OLD_ID> --json`: succeeds with `integrity_ok: true`, zero `POST_COMPLETION_DRIFT` / `LIVE_WORKSPACE_PROBE_FAILED` flags, and still catches a tampered historical hash chain with exit `3`.
5. **Oracle 5 (`arlog show <seq>` non-proof & proof):** On a `Rationale` / `StateUpdate` event, `arlog show <seq>` prints full metadata + payload (exit `0`), `arlog show <seq> --json` emits `{ data_trust, branch, event }` without `proof_detail`, and `--offset 0` / `--max-bytes 10` / `--raw` fail with exit `2`. On a `Proof` event, `arlog show <seq>` prints provenance + `env_passed_keys` + sliced output, `--json` includes both `event` and `proof_detail`, and `--raw` writes the exact UTF-8 slice verbatim.
6. **Oracle 6 (`arlog proof-detail <seq>` MCP parity & slicing):** On a `Proof` event, `arlog proof-detail <seq> --offset X --max-bytes Y --json` produces the exact `ProofDetail` fields (`captured_bytes`, `returned_bytes`, `has_more`, `next_offset`, `env_passed_keys`, `output_blake3`, `hint` on scrubbed `RED` proof), `--raw` emits exact slice bytes, offset >= `captured_bytes` returns empty slice with exit `0`, mid-codepoint `--max-bytes 1` fails with exit `2`, non-proof `<seq>` fails with exit `2`, missing `<seq>` fails with exit `1`, and `seq == 0` fails with exit `2`.
7. **Oracle 7 (Historical `--session <ID>` on `show` & `proof-detail`):** Inspecting a proof event inside an archived session (`.arlog/archive/<ID>/`) via `arlog show <seq> --session <ID>` and `arlog proof-detail <seq> --session <ID> --raw` succeeds read-only without mutating `.arlog/HEAD` or creating files.
8. **Oracle 8 (Terminal text sanitization):** Ledger event containing ANSI CSI (`\x1b[31m`), BiDi RLO (`\u{202E}`), Unicode Tag (`\u{E0041}`), and C0 `\x07` renders stripped/neutralized in `arlog audit` and `arlog show` text output while `--json` preserves exact JSON serialization and `data_trust` labeling.
9. **Oracle 9 (MCP `arlog_get_recent_events` filter & `scanned_tip_seq`):** Via JSON-RPC `tools/call` on `arlog_get_recent_events`:
   - Unfiltered call returns existing keys plus `scanned_tip_seq == last_seq`.
   - `types: ["proof"]`, `task`, `actor`, and `stage: "GREEN"` / `"RED"` filter accurately matching `arlog tail`.
   - When newer events exist after `since_seq` that do not match the filter, `events` is empty (`count: 0`) and `scanned_tip_seq` equals the true branch tip so subsequent polling advances cleanly.
   - `types: []`, `types` with 10 entries, invalid type name, invalid `stage`, invalid `task`/`actor` return structured `INVALID_INPUT` tool errors; unknown top-level field returns JSON-RPC `-32602`.
10. **Oracle 10 (Docs & Quality Gates):** `skills/arlog-ops/references/cli.md <= 16,384 B`, `skills/arlog-ops/SKILL.md <= 5,500 B`, and `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets --locked` passes 100%.
