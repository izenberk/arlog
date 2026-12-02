# Spec 06: Projector Views (Markdown Session, Compact Handoff & Human Control Dashboard)

## 1. Metadata & Ownership Mode

- **Status:** `LOCKED` (user-authorized via explicit `lock and implement` sign-off on locked brief `docs/briefs/06-projector-views.md`)
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/06-projector-views.md`
- **Target Paths:** `src/adapters/outbound/mod.rs`, `src/adapters/outbound/projector/{mod.rs, sanitize.rs, dashboard.rs, handoff.rs, markdown.rs}`, `tests/projector_views.rs`
- **Approved Crates:** Zero new crates added to `Cargo.toml` (uses `std` + `crate::core::{domain, ports}` only).

## 2. Scope & Explicit Non-Goals

- **In Scope:** Pure, synchronous, infallible `TextProjector` implementing `crate::core::ports::Projector` (`to_markdown_session`, `to_compact_handoff`, `to_dashboard`), plus linear-time anti-spoofing sanitization, dynamic Markdown fencing, strictly budgeted YAML 1.2 compact handoff assembly, and plain-ASCII CLI dashboard rendering.
- **Explicit Non-Goals:** Disk persistence of `session.md` (`07`), CLI/MCP inbound adapters (`07`–`08`), modifying shared contracts in `src/core/domain/` or `src/core/ports/`, secret redaction (`02`), hash verification (`02`/`05`), ANSI colorization, emoji chrome, or async I/O.

## 3. Public Contracts & Constants

### 3.1 `TextProjector` (`src/adapters/outbound/projector/mod.rs`)

```rust
pub const MAX_HANDOFF_BYTES: usize = 16_384;
pub const MAX_SINGLE_LINE_BYTES: usize = 256;
pub const MAX_IDENTIFIER_DISPLAY_BYTES: usize = 128;
pub const MAX_MARKDOWN_PROOF_SNIPPET_BYTES: usize = 16_384;
pub const MAX_HANDOFF_MODIFIED_FILES: usize = 8;
pub const SHORT_HASH_DISPLAY_LEN: usize = 12;
pub const TRUNCATION_SUFFIX: &str = "... [truncated]";

#[derive(Debug, Default, Clone, Copy)]
pub struct TextProjector;

impl TextProjector {
    pub const fn new() -> Self {
        Self
    }
}
// impl Projector for TextProjector
```

Re-exported from `src/adapters/outbound/mod.rs` as `pub use projector::TextProjector;`.

### 3.2 Internal Module Map (`src/adapters/outbound/projector/`)

- `mod.rs`: Constants, `TextProjector`, `Projector` trait impl, shared task verification badge derivation (`VerificationBadge::{Proven, Waived, Unverified}`), task priority ordering, and short-hash formatting.
- `sanitize.rs`: `O(n)` single-pass ANSI/VT/BiDi/control stripper, UTF-8-safe byte-bounded truncation, single-line normalization, multi-line sanitization, dynamic CommonMark code fencing (`markdown_fence`, `markdown_inline_code`), and YAML 1.2 double-quoted scalar escaping (`yaml_quote`).
- `dashboard.rs`: Plain-ASCII Human Control Dashboard renderer (`render_dashboard`).
- `handoff.rs`: Strictly byte-budgeted (`<= 16_384` bytes) YAML 1.2 compact A2A handoff renderer (`render_compact_handoff`).
- `markdown.rs`: Full-fidelity Markdown session log renderer (`render_markdown_session`).

## 4. Data Layout & Execution Mechanics

### 4.1 Linear-Time Sanitization (`sanitize.rs`)
- Single-pass `O(n)` scanner over UTF-8 input; zero regex allocations, zero panics, zero unchecked slice indexing:
  - **ANSI/VT escape stripping:**
    - CSI: `ESC [` (`\x1b[`) or 8-bit CSI (`U+009B`) followed by parameter bytes `0x30..=0x3F`, intermediate bytes `0x20..=0x2F`, and final byte `0x40..=0x7E` (or truncated at EOF).
    - OSC: `ESC ]` terminated by BEL (`\x07`), ST (`ESC \`), or EOF.
    - DCS / SOS / PM / APC: `ESC P`, `ESC X`, `ESC ^`, `ESC _` terminated by ST (`ESC \`) or EOF.
    - Other `ESC` sequences: `ESC` + `0x20..=0x2F`* + `0x30..=0x7E` (or single byte `0x40..=0x7E`, or bare trailing `ESC`).
  - **BiDi & control stripping:** Drop Unicode BiDi controls (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`), `U+FEFF`, and all `char::is_control()` bytes except those explicitly normalized below.
  - **`sanitize_single_line(input, max_bytes)`:** Strip ANSI/VT/BiDi; map `\r\n`, `\n`, `\r`, `\t`, `U+0085`, `U+2028`, `U+2029` runs into a single ASCII `' '` (preventing line/key injection and `\r` terminal overwrite); drop remaining control chars; truncate to `<= max_bytes` on a valid UTF-8 char boundary, appending `TRUNCATION_SUFFIX` when truncated (if `max_bytes >= TRUNCATION_SUFFIX.len()`).
  - **`sanitize_multiline(input, max_bytes)`:** Strip ANSI/VT/BiDi; normalize `\r\n` -> `\n`; drop bare `\r` and all other control chars except `\n` and `\t`; truncate to `<= max_bytes` on a valid UTF-8 char boundary with `TRUNCATION_SUFFIX` when truncated.
  - **`markdown_fence(content)`:** Count longest contiguous run `k` of `` ` `` in `content`; return `` "`".repeat(k.max(2) + 1) `` (minimum 3 backticks).
  - **`markdown_inline_code(content)`:** Count longest contiguous run `k` of `` ` `` in `content`; wrap with `k + 1` backticks (padding with a space on both sides if `content` starts/ends with `` ` `` or space).
  - **`yaml_quote(s)`:** Emit YAML 1.2 / JSON-compatible double-quoted scalar escaping `\`, `"`, `\n`, `\r`, `\t`, and any control char `< 0x20` as `\u00XX`.

### 4.2 Truthful Verification Badge & Ordering (`mod.rs`)
- `VerificationBadge` derivation from `(task: &TaskRecord, state: &SessionState)`:
  1. If `task.latest_proof_verified && task.latest_proof_stage == Some(ProofStage::Green)` -> `Proven` (`[PROVEN]`).
  2. Else if `task.status == TaskStatus::Completed` and `task.completion_evidence == Some(CompletionEvidence::HumanWaiver { decision_seq })` and `state.decisions.get(&decision_seq).is_some_and(|d| d.authority_tier == AuthorityTier::HumanCli && d.is_proof_waiver && d.superseded_by.is_none())` -> `Waived` (`[WAIVED]`).
  3. Else -> `Unverified` (`[UNVERIFIED]`) — fail-closed against tampered `state.json`, revoked waivers, Tier-1 waivers, or newer `RED` proofs.
- Deterministic task sort order: `Blocked (0) < Failed (1) < InProgress (2) < Pending (3) < Completed (4)`, tie-broken by task name ascending.
- Deterministic pending gate sort order: `blocking` descending (`true` first), `requested_seq` ascending, `request_id` ascending.

### 4.3 Human Control Dashboard (`dashboard.rs`)
- Pure ASCII framing and uppercase status tags (`0` ANSI sequences, `0` emoji chrome).
- Top block: header banner, `Session`, `Branch` (`last_seq`, `short_hash`), optional `Forked` lineage (`parent@fork_seq`, `short_anchor`), prominent `Status : [HALTED] <reason>` banner whenever `state.halted`, and `Goal` (`(none)` when absent).
- Sections in fixed order:
  1. `[Tasks]` — priority-sorted tasks showing `[STATUS]`, `[PROVEN|WAIVED|UNVERIFIED]`, proof summary (`OS-VERIFIED GREEN (#N)` / `RED (#N)` / `WAIVED (#N)` / `NONE`), attempts, optional sanitized `Error` (256 B cap), and optional `Files` list. Empty -> `  (none)`.
  2. `[Pending Human Gates]` — blocking-first gates with `[request_id]`, task, intent, `BLOCKING`/`NON_BLOCKING`, `seq #N`, sanitized `Question` (256 B cap), and optional `Options`. Empty -> `  (none)`.
  3. `[Decisions]` — summary counts (`Active`, `Superseded`, `Waivers`) + per-decision lines in `seq` order showing tier, `ACTIVE` vs `SUPERSEDED by #N`, optional `[WAIVER]`, `req`, and `task`. Empty -> `  (none)`.
  4. `[Security Audit Alerts]` — all `sae_windows` entries with `count > 0 || suppressed_count > 0`, showing violation type, recorded count, and suppressed count. Empty -> `  (none)`.

### 4.4 Compact A2A Handoff (`handoff.rs`)
- Valid YAML 1.2 output strictly guaranteed `output.len() <= MAX_HANDOFF_BYTES` (`16_384` bytes).
- All header identifiers sanitized to `<= 128` bytes; all free-text fields sanitized single-line to `<= 256` bytes; every string scalar emitted via `yaml_quote`.
- Fixed section assembly with reserved minimum footer budgets so truncation NEVER cuts mid-entry or emits invalid YAML:
  1. **Mandatory Header (never evicted):** `schema_version`, `session`, `branch`, `last_seq`, `last_hash`, `halted`, optional `halt_reason`, optional `fork` block, `goal` (quoted or `null`).
  2. **`pending_gates`:** Blocking-first; if overflowing budget, emit `pending_gates_omitted: <N>`.
  3. **`security_alerts`:** All non-zero `sae_windows`; if overflowing budget, emit `security_alerts_omitted: <N>`.
  4. **`tasks`:** Priority-sorted (`Blocked`/`Failed`/`InProgress`/`Pending` ahead of `Completed`); cap `modified_files` at `MAX_HANDOFF_MODIFIED_FILES` (`8`); if overflowing budget, emit `tasks_omitted: <N>`.
  5. **`decisions`:** Active (non-superseded) decisions only, newest-first (`seq` descending); emit `decisions_superseded_omitted: <M>` when `M > 0` and `decisions_omitted: <N>` when truncated by budget.
  6. **`delta_events`:** Walk `delta` newest-to-oldest to pack the most recent events that fit within remaining budget (reserving space for `delta_events_omitted: <N>` if any older events are shed), then emit kept events in caller-supplied order. Raw `Proof.output_snippet` is strictly omitted. Events where `event.branch != state.branch` include `branch_mismatch: "<sanitized_branch>"`.

### 4.5 Markdown Session Log (`markdown.rs`)
- Deterministic CommonMark/GFM document:
  1. `# arlog Session Log` + top-level `> **BRANCH HALTED:** <reason>` blockquote when `state.halted`.
  2. Session metadata list (`Session`, `Branch`, `Last Seq`, `Last Hash`, optional `Forked From`, `Goal`).
  3. `## State Summary` with tasks, pending gates, decision counts, and security audit alerts.
  4. `## Event Timeline` rendering **every** event in `events` in caller-supplied order (`_No events recorded._` when empty). Each event renders `### #<seq> - <TYPE> (<ts>)`, actor/ID/hash metadata, explicit `Branch Mismatch` notice if `event.branch != state.branch`, and full sanitized variant fields. `Proof.output_snippet` (when non-empty) is sanitized via `sanitize_multiline(..., MAX_MARKDOWN_PROOF_SNIPPET_BYTES)` and wrapped in `markdown_fence(&snippet)`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| ANSI CSI/OSC/DCS/C1 escape sequences or `\r` overwrite in payload | Single-pass byte/char state machine in `sanitize.rs` | Stripped completely before emission across all 3 views | `O(n)` time, `<= n` bytes |
| Unicode BiDi Trojan Source overrides (`U+202E`, `U+2066`, etc.) | Explicit BiDi codepoint filter | Stripped across all 3 views | `O(n)` |
| Newline injection forging `[PROVEN]` line or YAML `status: COMPLETED` | Single-line sanitizer + `yaml_quote` | Collapsed to space and double-quoted; cannot create new lines/keys | `O(n)` |
| Payload containing ```` ``` ```` or 50 backticks in `Proof.output_snippet` | `markdown_fence` longest-run scan | Fence length set to `max_run + 1`; zero fence breakout | `O(n)` |
| 1,000 tasks + 100 max-size (64 KB) delta events in `to_compact_handoff` | Exact byte-budget accounting per section + reserved tails | Sheds lowest-priority/older items, emits `*_omitted` counts, stays `<= 16_384` B valid YAML | `<= 16_384` B output |
| Multi-byte UTF-8 (emoji, CJK, Thai) straddling 256 B / 16 KB boundary | `is_char_boundary` backwards walk | Truncates cleanly at char boundary + `... [truncated]`, zero panics | `O(1)` boundary step |
| Empty/fresh `SessionState` with zero events | Explicit empty branches | Renders complete headers with `(none)` / `[]` / `_No events recorded._` | `O(1)` |
| Cross-branch or unsorted `events` slice | `event.branch != state.branch` check | Renders in caller order with explicit branch-mismatch annotation, zero panics | `O(events)` |
| Revoked `HumanWaiver` or newer `RED` proof after `COMPLETED` | `VerificationBadge` checks `superseded_by` and `latest_proof_seq` | Downgrades badge to `[UNVERIFIED]` | `O(log decisions)` |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Empty State & Determinism):** Calling all three `TextProjector` methods twice on a fresh `SessionState::new_root("2026-12-02-001", "main")` and `&[]` yields byte-for-byte identical non-empty strings containing explicit empty placeholders (`(none)` / `[]` / `_No events recorded._`).
2. **O2 (Dashboard Verification Badges & ASCII Purity):** Dashboard accurately labels OS-verified completed task as `[PROVEN]`, active waiver-completed task as `[WAIVED]`, revoked-waiver or unproved task as `[UNVERIFIED]`, displays pending blocking gates, decision counts, and SAE alert counts, and emits zero ANSI escape bytes (`\x1b`) and zero non-ASCII chrome characters.
3. **O3 (Halted Branch Prominence):** When `state.halted == true`, all three views render the halt banner with sanitized `halt_reason` near the top; even under extreme saturation (500 tasks + 100 large delta events), compact handoff still contains `halted: true` and `halt_reason`.
4. **O4 (Anti-Spoofing Sanitization Across All Views):** Injecting `\x1b[32m[PROVEN]\x1b[0m`, OSC 8 hyperlink `\x1b]8;;https://evil\x07click\x1b]8;;\x07`, `\rFAKE [PROVEN]`, BiDi `\u{202E}`, NUL `\0`, and `\nstatus: COMPLETED\n` into goals, task errors, questions, and proof outputs results in zero `\x1b`, `\r`, `\0`, or BiDi codepoints in any of the three views, and zero forged top-level lines/keys.
5. **O5 (Dynamic Markdown Fencing):** A `Proof` event whose `output_snippet` contains ```` ``` ```` and ````` ````` ````` is rendered in `to_markdown_session` inside a fence of at least 6 backticks, preserving the sanitized snippet verbatim without breaking out of the code block; all 9 `EventDetail` variants render without loss.
6. **O6 (Compact Handoff Hard 16 KB Budget & Priority Shedding):** Given a `SessionState` with 400 tasks (mixing `Blocked`, `Failed`, `InProgress`, `Completed`), 50 superseded + 20 active decisions, and 100 delta events carrying 16 KB `Proof.output_snippet` payloads:
   - `handoff.len() <= 16_384` bytes strictly.
   - Raw proof snippet text is absent from the handoff.
   - `Blocked`/`Failed` tasks appear ahead of `Completed` tasks, `decisions_superseded_omitted: 50` is reported, `*_omitted` counts are emitted for shed sections, and the newest delta events survive ahead of older ones in caller order.
   - Single-line free-text fields (including multi-byte Thai/CJK/emoji strings > 256 bytes) truncate cleanly on UTF-8 boundaries with `... [truncated]` and zero panics.
7. **O7 (Cross-Branch & Unsorted Events + QueryService Integration):** Passing unsorted or cross-branch events to `to_markdown_session` and `to_compact_handoff` preserves caller order and emits explicit branch-mismatch annotations; wiring `TextProjector` into `QueryService::get_handoff` works end-to-end with zero changes to `src/core/`.
