# Requirements Brief: 11 — Configurable Display Timezone Offset (`display_tz`, `ARLOG_TZ`, `--tz`)

**Status:** LOCKED  
**Slice:** `11-display-timezone`  
**Architecture Reference:** `docs/BLUEPRINT.md`

---

## 1. Problem & Success Criteria

Allow operators to view `arlog` timestamps in their local fixed UTC offset (for example `+07:00`) across terminal and handoff projections while keeping all persisted ledger events and BLAKE3 hash chains strictly in canonical UTC (`Z`). Success is observable when a workspace can configure `"display_tz": "+07:00"` in `.arlog/config.json` (hot-reloaded by running MCP sessions), operators can override it globally via environment variable `ARLOG_TZ` or per invocation via `--tz <OFFSET>`, all text projections (`tail`, `report`/`md`, `status --handoff`, and MCP `arlog_get_state` handoff) format timestamps with the resolved offset, machine JSON outputs (`tail --json`, `arlog_get_recent_events`) preserve raw stored UTC timestamps, and existing UTC hash chains and configs remain 100% backward compatible.

## 2. Explicit Non-Goals

- Changing stored event timestamps in `events.jsonl` away from UTC (`Z`) — storage remains strictly UTC for deterministic BLAKE3 hashes and cross-machine portability.
- Adding IANA named timezone databases (e.g., `Asia/Bangkok`) or unsafe OS local-offset probes — excluded to preserve zero new dependencies and `#![forbid(unsafe_code)]`.
- Converting timestamps inside raw JSON outputs (`tail --json`, `status --json`, `replay --json`, `arlog_get_recent_events`) — JSON outputs mirror exact persisted ledger state.
- Adding a dedicated CLI command to mutate `.arlog/config.json` — operators edit `.arlog/config.json` directly or set `ARLOG_TZ` / `--tz`.

## 3. Actors & Trust Model

- **Human Operator & AI Agents:** Configure display offset via CLI `--tz`, environment `ARLOG_TZ`, or `.arlog/config.json` `"display_tz"`.
- **External / Untrusted Inputs:** Offset strings from CLI flags, environment variables, and `config.json`, plus event `ts` strings read from disk, are treated as untrusted input. Invalid offset strings fail closed with a usage/validation error before rendering; malformed stored `ts` strings in projections fall back safely to the sanitized raw string without panicking.

## 4. Core Invariants & Hard Bounds

1. **UTC Storage Invariant:** Persisted `events.jsonl` records and BLAKE3 hash calculation always use UTC RFC 3339 (`Z`), never mutated by display timezone settings.
2. **Resolution Precedence (Highest to Lowest):**
   - CLI flag `--tz <OFFSET>`
   - Environment variable `ARLOG_TZ`
   - Workspace `.arlog/config.json` field `"display_tz"` (optional; omitted means UTC)
   - Default: `UTC` (`+00:00`, formatted with `Z` for exact backward compatibility)
3. **Strict Offset Syntax & Bounds:**
   - Accepts `"UTC"`, `"Z"` (case-insensitive), or `"±HH:MM"` (exact 6 ASCII bytes: `+` or `-`, two-digit hours, `:`, two-digit minutes).
   - Valid range: `-12:00` through `+14:00` inclusive (`-43,200` to `+50,400` seconds), covering all standard earth UTC offsets (including half-hour and 45-minute zones).
   - Maximum offset string length: `6` bytes.
4. **Hot-Reload Compatibility:** Running `arlog mcp` sessions reload `"display_tz"` changes in `.arlog/config.json` automatically unless overridden by `--tz` or `ARLOG_TZ`.
5. **Zero New Dependencies & Zero `unsafe`:** Uses only existing workspace capabilities without new external crates or unsafe code.

## 5. Failure & Edge-Case Policy

- **Invalid `--tz` Flag or Invalid `ARLOG_TZ` Environment Variable:** Fail closed before workspace I/O with diagnostic on `stderr` and `exit 2`.
- **Invalid `"display_tz"` in `.arlog/config.json`:** Fail closed on config validation (`exit 2` in CLI, tool error in MCP) without mutating ledger state.
- **`--tz` Passed to `init` or `update`:** Reject with `exit 2` since neither command renders ledger timestamps.
- **Unparseable Event Timestamp in Projection:** Never panic; fall back to sanitized raw timestamp string.
- **Zero-Offset (`UTC`, `Z`, `+00:00`, `-00:00`):** Normalize to `0` seconds and render with `Z` suffix, guaranteeing byte-for-byte parity with prior releases.

## 6. Open Risks / Deferred Decisions

- IANA named timezone support with DST transitions (`Asia/Bangkok`, `America/New_York`) — `DEFERRED` to post-v1.x to avoid tzdb crate bloat.
- Automatic OS timezone detection — `DEFERRED` because safe multi-threaded local-offset lookup is restricted on Unix under `#![forbid(unsafe_code)]`.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Storage vs. Display Conversion** | Keep storage strictly UTC (`Z`); convert only in text projections | Store local timestamps directly in `events.jsonl` | Raw `events.jsonl` and `--json` outputs still show `Z` timestamps, preserving deterministic cross-machine BLAKE3 hashes |
| **Offset Format** | Explicit fixed offsets (`UTC`, `Z`, `±HH:MM` in `-12:00..=+14:00`) | IANA timezone names (`chrono-tz`/`jiff`); unsafe OS local-offset lookup | Operators specify fixed offset (e.g., `+07:00`) rather than city name, keeping zero new crates and `#![forbid(unsafe_code)]` |
| **Precedence Order** | `--tz` > `ARLOG_TZ` > `config.json` `display_tz` > `UTC` | Config-only with no global override | Operators can set `ARLOG_TZ=+07:00` once in their shell profile across all repos or override per repo/command |
