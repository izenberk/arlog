# Requirements Brief: 09 — Top-Level CLI `report` Command (`md` Alias)

**Status:** LOCKED  
**Slice:** `09-cli-report-command`  
**Architecture Reference:** `docs/BLUEPRINT.md`

---

## 1. Problem & Success Criteria

Promote full-history human-readable Markdown reporting and `session.md` materialization out of `arlog status` into a dedicated, verb-based top-level CLI subcommand: `arlog report` (with visible short alias `md`). This keeps `arlog status` focused strictly on pure, read-only current-state snapshots (Human Control Dashboard, compact A2A handoff, raw JSON) while giving developers an intuitive zero-token terminal command for reading or exporting full session audit reports. Success is observable when `arlog report` (and `arlog md`) streams the sanitized full Markdown report to `stdout`, `arlog report --write` (`-w`) atomically writes `session.md` inside the active branch directory and prints `Wrote <path>` (or also streams Markdown when `--stdout` is combined), legacy `arlog status --markdown` and `arlog status --write-session-md` continue working as hidden v1.1 compatibility aliases, and all existing exit-code, locking, and security invariants hold unchanged.

## 2. Explicit Non-Goals

- Arbitrary filesystem output paths (e.g., `--out <PATH>`) — writes stay strictly confined to the active branch's `session.md` (shell redirection covers custom paths).
- Additional export formats (HTML, PDF, CSV) or filtering flags (date range, event-type filters, stripping proof snippets) — excluded from this slice.
- Exposing Markdown report rendering as an MCP tool — Markdown remains CLI-only and human-facing to protect agent token budgets.
- Moving `--handoff` or `--json` out of `arlog status` — both remain under `status` unchanged.
- Modifying core domain types, shared ports, hash-chain storage, or the Markdown projection layout/sanitization rules.

## 3. Actors & Trust Model

- **Human Developer / Terminal Operator (Tier 2 CLI):** Invokes `arlog report` / `arlog md` locally for interactive reading, piping to terminal viewers (`bat`, `glow`, `less`), or materializing `session.md`. Zero LLM tokens or network calls are involved.
- **Ledger Content (Untrusted / Potentially Adversarial):** Event payloads may contain terminal escape sequences, control characters, BiDi overrides, or backtick sequences; all rendered Markdown must pass through the existing sanitizer and dynamic fencing before reaching `stdout` or `session.md`.
- **Filesystem & Concurrency Boundary:** Concurrent CLI and MCP processes may access the same workspace; reads and atomic `session.md` writes must coordinate via existing workspace locking and confine all writes strictly inside `.arlog/sessions/<session>/branches/<branch>/session.md`.

## 4. Core Invariants & Hard Bounds

1. **Command Surface & Flags:**
   - Top-level subcommand `arlog report` with visible alias `md`, honoring global `--workspace <PATH>` and `--branch <NAME>` overrides.
   - Default (no flags): renders the full sanitized Markdown session report to `stdout` without mutating any file on disk.
   - `--write` (short `-w`): atomically writes `session.md` inside the active branch directory and prints `Wrote <path>` to `stdout` (without dumping Markdown unless `--stdout` is also passed).
   - `--stdout`: explicitly requests streaming the rendered Markdown to `stdout` (primary use: combining `--write --stdout` to materialize `session.md` and stream Markdown in one invocation).
2. **v1.1 Backward Compatibility:**
   - `arlog status --markdown` and `arlog status --write-session-md` remain functional as hidden legacy flags forwarding to the same Markdown rendering/write behavior, preserving existing v1.0 scripts and automation while removing them from `arlog status --help`.
3. **Pure Read-Only Ledger Guarantees:**
   - Neither `arlog report` nor `arlog report --write` appends ledger events, modifies `state.json`, or alters `HEAD`.
4. **Halted-Branch Diagnostics:**
   - When the target branch is `halted`, `arlog report` and `arlog report --write` succeed (exit `0`) by rendering the materialized state header and halt banner with an empty event list, allowing operators to inspect diagnostics safely.
5. **Hard Bounds (Inherited from Slices 06–07):**
   - Workspace upward directory walk depth cap: `64` parent directories.
   - Branch name cap: `64` bytes (strict path-segment validation before I/O).
   - Per-proof output snippet cap in Markdown: `16,384` bytes.
   - Workspace lock acquisition timeout: `1..=60` seconds (default `5` seconds from workspace config).

## 5. Failure & Edge-Case Policy

- **Broken `stdout` Pipe (e.g., `arlog md | head -n 20`):** Exit cleanly with code `0` and no panic output; if `--write --stdout` is used, `session.md` is atomically written before streaming so a broken pipe never leaves a partial file.
- **Uninitialized Workspace:** Emit diagnostic on `stderr` and exit `1`.
- **Invalid Branch Name or CLI Usage Error:** Emit diagnostic on `stderr` and exit `2`.
- **Corrupt Ledger / Integrity Failure on Non-Halted Read:** Emit diagnostic on `stderr` and exit `3`.
- **Atomic Write I/O Failure (`--write`):** Fail with exit `1` and diagnostic on `stderr` while leaving any previous `session.md` intact.

## 6. Open Risks / Deferred Decisions

- Removal of hidden legacy `status --markdown` / `status --write-session-md` flags — `DEFERRED` to v2.0.
- Optional `--out <PATH>` or format extensions (`--format html`) — `DEFERRED` to post-v1.1.
- Optional truncation/filtering flags for very large multi-thousand-event sessions (e.g., `--since-seq`, `--no-proofs`) — `DEFERRED` to post-v1.1.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Top-Level Command Verb** | `arlog report` with visible alias `md` | `arlog markdown` only; `arlog export`; keeping buried under `status` | Slightly narrower name than `export` if non-report formats are ever added later |
| **Default `--write` Output** | Quietly write `session.md` and print `Wrote <path>`; require `--stdout` to also print Markdown | Always dump full Markdown to `stdout` on `--write` | Users wanting both file write and piped output must pass `--write --stdout` |
| **Write Path Confinement** | Strictly confine `--write` to branch-local `session.md` | Accept arbitrary `--out <PATH>` filesystem target | Users wanting a custom path must use shell redirection (`arlog md > out.md`) instead of a built-in flag |
| **Legacy `status` Flags** | Keep `status --markdown` and `status --write-session-md` as hidden compatibility flags in v1.1 | Immediate breaking removal in v1.1 | Small compatibility surface retained in CLI argument definitions until v2.0 |
