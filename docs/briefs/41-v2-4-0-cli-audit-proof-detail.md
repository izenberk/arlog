# Requirements Brief 41 — `v2.4.0` CLI Audit & Proof Inspection Parity

- **Status:** FROZEN
- **Release Target:** `v2.4.0` (Phase 2 Slice 41; crate version remains `2.3.3` until Phase 2 completes in Slice 43; zero new crates, zero new MCP tools)
- **Origin:** `ADR-0010` Phase 2 (Slice 41), `docs/ROADMAP.md`, and the 6 Engineering Pillars in `docs/BLUEPRINT.md`

## 1. Problem & Success Criteria

`arlog` already ships a 30-rule audit engine (`AuditDigest`), UTF-8-safe byte-ranged proof output inspection (`ProofDetail` with `env_passed_keys`), and structured event filtering (`EventFilter`), but operators lack CLI surfaces for audit and single-event/proof drill-down while MCP agents cannot filter `arlog_get_recent_events` by event type, task, actor, or proof stage.

**Success Criteria:**
1. `arlog audit` exposes the existing 30-rule audit engine on the CLI with `--task <TASK>`, `--since-seq <SEQ>`, `--max-chars <512..=16384>`, `--format <text|json>` (plus `--json` shorthand), and `--fail-on <critical|high|medium|low>`. It always prints the audit digest before exiting, always exits `3` when integrity fails (`integrity_ok == false`), exits `1` when `integrity_ok == true` and any risk flag meets or exceeds `--fail-on`, and exits `0` otherwise.
2. `arlog show <SEQ>` inspects any single ledger event (in human-readable text or `--json`), automatically displaying full proof capture provenance, `env_passed_keys`, `hint`, and bounded slicing (`--offset`, `--max-bytes`, `--raw`) when `<SEQ>` is a proof event while failing with exit `2` if proof-slicing flags are passed for a non-proof event.
3. `arlog proof-detail <SEQ>` provides strict 1:1 CLI parity with MCP `arlog_get_proof_detail` (`--offset`, `--max-bytes`, `--json`, `--raw`), rejecting non-proof events with exit `2`.
4. Global `--session <ID>` is enabled read-only for `audit`, `show`, and `proof-detail` (resolving `.arlog/sessions/<ID>` then `.arlog/archive/<ID>`). When `--session <ID>` is passed to `audit`, live working-tree probes (Git drift, external symlinks, local environment comparison, current workspace policy seal, and current required completion suite) are skipped so historical audits stay deterministic and free of false-positive drift.
5. MCP `arlog_get_recent_events` accepts optional `types` (`1..=9` event kinds), `task`, `actor`, and `stage` (`RED` or `GREEN`) filters via the shared `EventFilter` validator, preserves `deny_unknown_fields`, and adds a strictly additive `scanned_tip_seq` field to its JSON response for TOCTOU-free cursor advancement.
6. `skills/arlog-ops/references/cli.md` documents `audit`, `show`, and `proof-detail` (and updated `--session` allowlist) within its `16,384 B` cap; `SKILL.md` remains within its `5.5 KiB` slim target.

## 2. Explicit Non-Goals

- Adding new audit rules beyond the existing 30 rules or changing `AuditDigest` / `ProofDetail` core JSON schemas.
- Adding new MCP tools or exposing historical `--session` inspection over MCP (`arlog mcp` remains scoped to the active session and 100% offline).
- Adding `--no-live-probe` for active-session audits unless needed later, or adding `--follow` / multi-event range syntax (`show 1..10`).
- Bumping crate version to `2.4.0` or adding `v2.4.0` entries to `CHANGELOG.md` (deferred to Slice 43).
- Adding third-party dependencies, `suite`/policy CLI commands (Slice 42), Windows packaging (Slice 43), or filestore scaling refactors (Slice 44–45).

## 3. Actors & Trust Model

- **Tier-2 Human Operator & CI Runners (trusted CLI callers):** Inspect branch/session health in CI pipelines, drill down into flagged events and redacted proof outputs, and pipe `--raw` proof slices or `--json` outputs to downstream tools.
- **Tier-1 Agent / Read-Only Auditor (offline MCP caller, untrusted inputs):** Queries filtered event streams via `arlog_get_recent_events` without burning context tokens on irrelevant events, and advances `since_seq` safely using `scanned_tip_seq`.
- **Untrusted Ledger Content:** All event fields, rationales, proof output snippets, and audit details are untrusted data. JSON outputs retain explicit `UNTRUSTED_DATA_NOT_INSTRUCTIONS` labeling; human-readable CLI text rendering strips ANSI/VT escape sequences and invisible Unicode/BiDi spoof characters before writing to terminal output (`--raw` emits the exact captured UTF-8 proof snippet slice verbatim for machine piping).

## 4. Core Invariants & Hard Bounds

1. **Strictly Read-Only Execution:** `audit`, `show`, `proof-detail`, and filtered `arlog_get_recent_events` MUST NEVER acquire an exclusive lock or mutate `.arlog/` files, `HEAD`, `state.json`, or `session.md`.
2. **Integrity-First Exit Precedence:** On `arlog audit`, integrity failure (`integrity_ok == false`: halted branch, BLAKE3 chain mismatch, unrecovered torn tail, config seal mismatch, or untrusted machine signature) MUST always return exit `3`, taking precedence over `--fail-on` (exit `1`) and printing the digest first.
3. **Truncation-Safe Threshold Evaluation:** `--fail-on <severity>` MUST evaluate against the full pre-truncation set of computed risk flags so a tight `--max-chars` budget can never silently hide a triggering flag.
4. **Single-Snapshot Filter Parity:** MCP `arlog_get_recent_events` MUST reuse the existing single-snapshot filtered query (`scanned_tip_seq` and matched `events` from the same read) so concurrent appends cannot cause missed events across `since_seq` polls.
5. **Hard Numeric Bounds:**
   - `audit --max-chars`: `512..=16,384` characters (default `8,192`); serialized JSON ceiling `32,768 B`.
   - `show` / `proof-detail` `--max-bytes`: `1..=16,384` bytes (default `4,096`); `--offset`: `>= 0`; `<SEQ>`: `>= 1`.
   - MCP `arlog_get_recent_events`: `limit` `1..=1,000` (default `20`), `types` `1..=9` valid event kinds (empty array rejected), `task`/`actor` identifier cap `<= 128 B`.
   - Embedded docs caps: `SKILL.md <= 8,192 B` (target `<= 5,500 B`), `references/cli.md <= 16,384 B`, MCP `initialize.instructions <= 2,048 B`.
6. **Architectural Guardrails:** Hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, zero async runtime, zero new dependencies, and full `v1.0–v2.x` BLAKE3 compatibility.

## 5. Failure & Edge-Case Policy

- **Corrupt / halted / torn-tail / tampered-seal branch in `arlog audit`:** Render the `AuditDigest` (text or JSON) with `integrity_ok: false` and relevant `CRITICAL` flags, then exit `3`. If the branch itself does not exist, return `BranchNotFound` (exit `1`).
- **Invalid arguments (`--max-chars` out of range, `--max-bytes` out of range or smaller than next UTF-8 codepoint, `seq == 0`, unknown `--format`/`--fail-on`, conflicting `--format` + `--json`, conflicting `--json` + `--raw`, `--offset`/`--max-bytes`/`--raw` on non-proof in `show`, non-proof `<SEQ>` in `proof-detail`, empty `types: []` or unknown filter in MCP):** Fail closed with exit `2` on CLI or structured invalid-params / `INVALID_INPUT` error in MCP.
- **Missing event sequence (`seq` not found on branch):** Fail closed with `EventNotFound` (exit `1`).
- **Offset at or past `captured_bytes` on a proof event:** Return an empty slice (`returned_bytes: 0`, `has_more: false`, `next_offset: captured_bytes`) cleanly with exit `0`, matching MCP `arlog_get_proof_detail`.
- **Broken pipe (`SIGPIPE` / `BrokenPipe`) on stdout:** Exit cleanly with exit `0` (matching `status`, `stats`, `tail`, `branch list`).
- **Historical `--session <ID>` not found or symlinked:** Reject symlinks/path traversal fail-closed (`EXIT_INTEGRITY` / `EXIT_USAGE`); missing session returns `SessionNotFound` (exit `1`).
- **MCP `arlog_get_recent_events` with `stage` plus non-proof `types`:** Succeed deterministically returning `0` matched events and the accurate `scanned_tip_seq` (matching `arlog tail` semantics).

## 6. Open Risks / Deferred Decisions

- **Active-session `--no-live-probe` flag (DEFERRED):** Operators auditing an active session without Git installed already receive `LIVE_WORKSPACE_PROBE_FAILED` (advisory, does not flip `integrity_ok`); an explicit `--no-live-probe` flag can be added later if needed.
- **Backward-segment single-event scan optimization (DEFERRED to Slice 44):** `show <SEQ>` and `proof-detail <SEQ>` currently read branch events via existing `LedgerStore` paths; O(1)/backward-segment lookup lands in Slice 44.
- **CLI `--tz` formatting inside `AuditDigest` JSON (DEFERRED):** JSON keeps canonical UTC `Z` timestamps; human text views honor `--tz` / `ARLOG_TZ` / `config.json` `display_tz`.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| `audit` CI exit codes | Always exit `3` on `!integrity_ok`; default exit `0` on advisory flags; opt-in `--fail-on <severity>` exits `1` | Default fail on `CRITICAL` flags; exit `3` for all `--fail-on` matches | CI jobs wanting to fail on non-integrity `CRITICAL` flags (e.g., `WAIVER_COMPLETION`) must explicitly pass `--fail-on critical` |
| `show` vs. `proof-detail` surface | Both commands: `show <SEQ>` inspects any event (with proof slicing on proofs), `proof-detail <SEQ>` enforces proof-only MCP parity | Proof-only single command with alias; single command without strict proof-only mode | Minor CLI subcommand overlap between `show` and `proof-detail` for proof events |
| `audit` output format flags | `--format <text\|json>` (default `text`) plus mutually exclusive `--json` shorthand | Only `--format`; only `--json` | Two equivalent ways to request JSON output in `arlog audit` |
| Historical `--session` audit probes | Allow `--session` on `audit`/`show`/`proof-detail`; skip live Git/symlink/env/seal/suite probes on historical sessions | Run live probes against historical sessions; forbid `--session` on `audit` | Historical `audit` cannot detect post-hoc drift against the current working tree, only ledger-intrinsic integrity and rules |
| MCP `arlog_get_recent_events` schema | Additive optional `types`, `task`, `actor`, `stage` inputs plus additive `scanned_tip_seq` response field | Accept both `type` and `types`; omit `scanned_tip_seq` | Callers filtering a single event kind must pass a 1-element array (`types: ["proof"]`), and JSON responses include one extra integer field |
| Text rendering vs. `--raw` slicing | Strip ANSI/BiDi/control chars in human text output; emit exact captured UTF-8 slice verbatim with `--raw` | Always sanitize `--raw`; emit raw unescaped text in human output | Piping `--raw` directly to a terminal without a pager or tool bypasses terminal escape stripping (mitigated by proof capture already stripping ANSI) |
