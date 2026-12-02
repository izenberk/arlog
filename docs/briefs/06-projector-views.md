# Requirements Brief: 06 — Projector Views (Markdown Session, Compact Handoff & Human Control Dashboard)

**Status:** LOCKED  
**Slice:** `06-projector-views`  
**Architecture Reference:** `docs/BLUEPRINT.md`

---

## 1. Problem & Success Criteria

Implement the pure, synchronous outbound projector adapter that transforms materialized branch state and execution ledger events into three deterministic, injection-safe human and agent views: an audit-grade Markdown session log, a token-efficient compact Agent-to-Agent (A2A) handoff document, and a plain-text CLI Human Control Dashboard. Success is observable when all three views render identically across runs with zero filesystem or OS side effects, untrusted agent and command text cannot spoof terminal status badges or break out of Markdown/YAML structure, compact handoff output stays strictly within its 16 KB byte budget while prioritizing actionable state over historical noise, and the dashboard clearly distinguishes OS-verified proofs (`[PROVEN]`), human waivers (`[WAIVED]`), unverified work (`[UNVERIFIED]`), blocking gates, security audit alerts, and halted branches.

## 2. Explicit Non-Goals

- Persisting `session.md` to disk or watching files for live updates — deferred to CLI inbound adapter (`Slice 07`) if needed; Slice `06` performs pure in-memory string rendering only.
- Modifying shared domain models or the outbound projector contract (e.g., adding event parameters to the dashboard or caching extra prose in materialized state) — Slice `06` adheres strictly to the Slice `01` contracts.
- Re-running secret redaction or cryptographic hash verification — redaction and hash integrity are enforced upstream by Slices `02`–`05`.
- ANSI terminal colorization, interactive pagination, or emoji iconography — excluded in favor of plain-text, pipe-friendly determinism (Blueprint Pillar 4).
- External template engines or network/async rendering — excluded from v1.0.

## 3. Actors & Trust Model

- **Callers (Query Service, CLI Adapter, MCP Adapter):** Invoke the three view renderers synchronously with materialized branch state and optional event slices. Calls are read-only and may run concurrently across threads without shared mutable state.
- **Input Content (Untrusted / Adversarially Controlled):** Although persisted payloads have passed secret redaction, free-text fields (goals, tool summaries, proof commands and outputs, file paths, questions, options, decisions, rationales, notes, errors, and halt reasons) originate from untrusted AI agents and arbitrary OS subprocess output. They may contain ANSI/VT escape sequences, carriage returns, NUL/control bytes, Unicode bidirectional override characters, embedded newlines, or Markdown/YAML delimiters.
- **Consumers (Human Developers & Downstream AI Agents):** Humans rely on the dashboard and Markdown log to audit truth vs. agent claims without visual spoofing; downstream LLMs ingest the compact handoff directly into finite context windows and rely on structured field boundaries not being forged by prior agent text.

## 4. Core Invariants & Hard Bounds

1. **Pure, Deterministic, Infallible Rendering:**
   - All three views perform zero filesystem, network, clock, or environment I/O and hold no mutable state.
   - Identical inputs always produce byte-for-byte identical UTF-8 output (map/collection ordering is deterministic).
   - No input combination (empty, oversized, malformed, unsorted, or deeply nested text) may ever panic.
2. **Uniform Anti-Spoofing & Format Sanitization (All Three Views):**
   - Strip all ANSI/VT escape sequences (CSI, OSC, and single-escape sequences), Unicode bidirectional control characters, and non-newline control characters (including carriage returns and NUL bytes) from every rendered text field.
   - Single-line fields collapse or escape line breaks so untrusted text can never inject forged dashboard lines (e.g., fake `[PROVEN]` lines) or forged YAML keys in compact handoff.
   - Multi-line code blocks in Markdown use dynamic fence lengths strictly longer than any backtick run inside the payload so untrusted output cannot break out of fenced blocks.
   - Compact handoff renders valid, deterministic, strictly quoted YAML-compatible key-value blocks so both LLMs and standard YAML parsers consume it unambiguously.
3. **Truthful Verification & Governance Signaling:**
   - Every task in the dashboard and handoff displays an unambiguous verification badge derived strictly from materialized state: `[PROVEN]` (completed with verified proof evidence, or latest proof is OS-verified green), `[WAIVED]` (completed via active human waiver evidence), `[UNVERIFIED]` (no passing OS-verified proof or waiver), plus explicit status markers (`[BLOCKED]`, `[HALTED]`, etc.).
   - Pending human gates (including request ID, task, intent, blocking flag, and sequence), active/superseded decision summaries, and security audit violation counts (including suppressed counts) are never silently hidden on the dashboard.
   - When a branch is halted, all three views surface a prominent top-level halt banner with the sanitized halt reason that cannot be dropped by size budgets.
4. **View-Specific Hard Bounds:**
   - **Compact A2A Handoff total size ceiling:** `16,384` bytes (`16 KB`) maximum output; if content exceeds budget, retain top-level metadata/halt banner/goal/pending gates/security alerts first, prioritize active/blocked/failed tasks ahead of completed tasks, omit superseded decisions, and append explicit omission counts (e.g., `+N omitted`) while staying strictly `<= 16,384` bytes.
   - **Compact A2A Handoff proof snippets:** Raw proof output snippets are omitted (retain task, command, exit code, stage, sequence, and OS-verified flag only) to uphold the 90% token-saving target.
   - **Single-line free-text cap (Compact Handoff & CLI Dashboard):** `256` bytes maximum per sanitized single-line field (e.g., goal, error, summary, question, decision, rationale, command), truncated on valid UTF-8 character boundaries with an explicit truncation suffix.
   - **Markdown Session Log fidelity:** Renders every event provided in caller order without dropping events; multi-line proof output snippets are preserved up to the upstream `16,384`-byte (`16 KB`) per-proof cap inside dynamically sized fences.
   - **Dashboard styling:** Plain ASCII framing and uppercase status tags only; `0` ANSI escape codes and `0` emoji characters emitted.

## 5. Failure & Edge-Case Policy

- **Empty / Fresh Session (No Goal, Zero Tasks, Zero Events, Zero Gates/Alerts):** Render complete, well-formed views with explicit empty-state placeholders (e.g., `(none)`) rather than empty strings or missing headers.
- **Halted Branch:** Render an unmissable halt banner with the sanitized halt reason at the top of all three views; budget trimming in compact handoff must never evict the halt banner.
- **Unsorted, Non-Monotonic, or Cross-Branch Events:** Never panic or silently drop events; render events in caller-supplied order and explicitly annotate any event whose branch differs from the state's branch.
- **Multi-Byte UTF-8 & Pathological Inputs:** All byte-length truncations align strictly to UTF-8 character boundaries and append an explicit truncation marker; long runs of backticks, control characters, or repeated newlines are neutralized in linear `O(n)` time.
- **Compact Handoff Extreme Saturation (e.g., 1,000 Tasks or 100 Max-Size Delta Events):** Gracefully shed lowest-priority tail items (completed tasks, older delta events) and report explicit omitted counts while strictly guaranteeing total output `<= 16,384` bytes and valid YAML structure.

## 6. Open Risks / Deferred Decisions

- Automatic or CLI-triggered writing of `session.md` to `.arlog/sessions/<id>/branches/<branch>/session.md` — `DEFERRED` to Slice `07` (`cli-adapter`).
- Displaying proof command strings, short event hashes, or rationale prose directly inside the state-only dashboard — `DEFERRED` to post-v1.0 unless shared materialized state is extended (available today via Markdown session view and `tail`/`replay`).
- Optional opt-in ANSI terminal coloring behind a TTY/NO_COLOR flag — `DEFERRED` to post-v1.0.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Contract & I/O Scope** | Pure in-memory string renderer adhering to locked Slice `01` projector contract | Expand shared contract/state for richer dashboard fields; write `session.md` inside projector | Dashboard shows materialized state fields only (no raw proof command text or rationale prose); `session.md` disk export deferred to CLI |
| **Sanitization Scope** | Uniform anti-spoofing sanitization (strip ANSI/VT/BiDi/control chars, single-line newline neutralization, dynamic Markdown fences) across all three views | Sanitize CLI dashboard only and leave Markdown/handoff raw | Raw ANSI formatting from test runners is stripped even in Markdown logs |
| **Compact Handoff Budget** | Hard `16 KB` total cap, `256 B` single-line field cap, omit proof output snippets and superseded decisions, prioritize active tasks with `+N omitted` counts | Unbounded verbatim rendering of all tasks and delta payloads | Agents needing full proof logs or superseded history must issue a targeted recent-events query |
| **Output Format & Styling** | Zero-ANSI plain ASCII dashboard with uppercase badges; strictly quoted YAML-compatible compact handoff | ANSI-colored emoji dashboard; free-form prose Markdown handoff | Less colorful terminal aesthetics in exchange for deterministic pipe/grep compatibility and machine-parseable handoffs |
| **Markdown Session Fidelity** | Render all supplied events with full redacted fields (up to upstream `16 KB` proof cap) and safe dynamic fencing | Cap total Markdown size or drop older events | Very large branch exports produce proportionally large Markdown strings in memory |
