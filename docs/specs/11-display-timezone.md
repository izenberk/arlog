# Technical Spec: 11 — Configurable Display Timezone Offset (`display_tz`, `ARLOG_TZ`, `--tz`)

## 1. Metadata & Ownership Mode

- **Slice:** `11-display-timezone`
- **Status:** `LOCKED` *(user-approved full-automate execution)*
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/11-display-timezone.md`
- **Target Paths:**
  - `src/core/domain/bounds.rs` (pure `parse_tz_offset_secs`, zero external crates)
  - `src/core/domain/state.rs` (optional `Config::display_tz` + validation)
  - `src/core/domain/mod.rs` (re-export `parse_tz_offset_secs`, `MIN_TZ_OFFSET_SECS`, `MAX_TZ_OFFSET_SECS`)
  - `src/adapters/outbound/projector/mod.rs` (`TextProjector::with_tz_offset_secs`, `format_display_ts`)
  - `src/adapters/outbound/projector/markdown.rs` (render event `ts` via `format_display_ts`)
  - `src/adapters/outbound/projector/handoff.rs` (render delta event `ts` via `format_display_ts`)
  - `src/adapters/inbound/cli/args.rs` (global `--tz` flag on `Cli`)
  - `src/adapters/inbound/cli/workspace.rs` (apply precedence `--tz` > `ARLOG_TZ` > `config.display_tz` > `UTC` on open & hot-reload)
  - `src/adapters/inbound/cli/mod.rs` & `handlers.rs` (wire `--tz` + `ARLOG_TZ`, reject `--tz` on `init`/`update`)
  - `src/adapters/inbound/mcp/server.rs` (pass optional tz override when opening runtime for `arlog mcp`)
  - `tests/projector_views.rs`, `tests/cli_adapter.rs`
  - `README.md`, `/home/izenberk/.gemini/config/skills/arlog-ops/SKILL.md`, `Cargo.toml` (`1.1.2`), `Cargo.lock`
- **Shared Contract Paths Touched:** Additive optional field `Config::display_tz` (`#[serde(default, skip_serializing_if = "Option::is_none")]`) + pure helper `parse_tz_offset_secs` in `src/core/domain/`. Zero breaking changes to any existing trait, struct, or serialized default.

---

## 2. Scope & Explicit Non-Goals

- **In Scope:** Pure UTC-to-offset display conversion in `TextProjector` (`format_event_line`, `to_markdown_session`, `to_compact_handoff`), optional `display_tz` in `Config`, global `--tz` CLI flag, `ARLOG_TZ` env fallback, MCP hot-reload of `display_tz`, deterministic tests, docs, and `v1.1.2` release bump.
- **Non-Goals:** Altering `SystemClock` / stored UTC `event.ts` / BLAKE3 hashing, adding Cargo dependencies or features, converting raw `--json` event fields, or IANA city-name tzdb support.

---

## 3. Public Contracts & Constants

### 3.1 Core Domain (`src/core/domain/bounds.rs` & `state.rs`)

```rust
pub const MIN_TZ_OFFSET_SECS: i32 = -43_200; // -12:00
pub const MAX_TZ_OFFSET_SECS: i32 = 50_400;  // +14:00
pub const MAX_TZ_STRING_BYTES: usize = 6;

pub fn parse_tz_offset_secs(spec: &str) -> Result<i32, ArlogError>;
```

- `Config` additive field:
  ```rust
  #[serde(default, skip_serializing_if = "Option::is_none")]
  pub display_tz: Option<String>,
  ```
- `Config::validate()` validates `if let Some(tz) = &self.display_tz { parse_tz_offset_secs(tz)?; }`.

### 3.2 Projector (`src/adapters/outbound/projector/mod.rs`)

```rust
#[derive(Debug, Default, Clone, Copy)]
pub struct TextProjector {
    display_tz_offset_secs: i32,
}

impl TextProjector {
    pub const fn new() -> Self { Self { display_tz_offset_secs: 0 } }
    pub const fn with_tz_offset_secs(offset_secs: i32) -> Self { ... }
    pub const fn tz_offset_secs(&self) -> i32 { self.display_tz_offset_secs }
}

pub(crate) fn format_display_ts(raw_ts: &str, offset_secs: i32) -> String;
```

### 3.3 CLI & Runtime Wiring (`args.rs`, `workspace.rs`)

- Global CLI arg on `Cli`:
  ```rust
  /// Display timezone offset (e.g. +07:00, -05:00, UTC; overrides ARLOG_TZ and config.json)
  #[arg(long, global = true)]
  pub tz: Option<String>,
  ```
- `WorkspaceRuntime::open_with_tz_override(root: PathBuf, tz_override: Option<i32>) -> Result<Self, ArlogError>` (keeping `WorkspaceRuntime::open(root)` delegating with `None` for full backward compatibility).
- `WorkspaceRuntime::reload_config_if_changed()` recomputes effective offset (`self.tz_override.or(config_offset).unwrap_or(0)`), updating `self.projector` and rebuilding `self.query` when config changes.

---

## 4. Execution Mechanics

### 4.1 `parse_tz_offset_secs(spec: &str)`

1. Reject empty or `spec.len() > MAX_TZ_STRING_BYTES` (`6`) or any control character -> `ArlogError::InvalidInput { field: "display_tz", .. }`.
2. If `spec.eq_ignore_ascii_case("UTC") || spec.eq_ignore_ascii_case("Z")`, return `Ok(0)`.
3. Otherwise require exact 6 ASCII bytes `[sign, h1, h2, b':', m1, m2]` where `sign` is `b'+'` or `b'-'`, `h1..m2` are ASCII digits, `mins <= 59`.
4. Compute `total = sign * (hours * 3600 + mins * 60)` using checked arithmetic; require `(MIN_TZ_OFFSET_SECS..=MAX_TZ_OFFSET_SECS).contains(&total)`. Normalize `-00:00` to `0`.

### 4.2 `format_display_ts(raw_ts: &str, offset_secs: i32)`

1. If `offset_secs == 0`, return `sanitize_single_line(raw_ts, MAX_IDENTIFIER_DISPLAY_BYTES)` directly (exact v1.0/v1.1 parity).
2. Otherwise parse strict RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS[.<frac>](Z|±HH:MM)`) into `time::OffsetDateTime` using `Date::from_calendar_date`, `Time::from_hms_nano`, and `UtcOffset::from_whole_seconds` (zero new crate features, zero panics).
3. Convert via `.to_offset(UtcOffset::from_whole_seconds(offset_secs))` and format via `.format(&Rfc3339)`.
4. If parsing or conversion fails for any non-standard input string, return `sanitize_single_line(raw_ts, MAX_IDENTIFIER_DISPLAY_BYTES)`.

### 4.3 Precedence Resolution in CLI (`run_cli_with_stdin`)

- Reject `cli.tz.is_some()` on `Command::Init` and `Command::Update` with `EXIT_USAGE` (`2`).
- Resolve `tz_override: Option<i32>`:
  1. If `cli.tz` is `Some(s)` -> `Some(parse_tz_offset_secs(s)?)` (`EXIT_USAGE` on invalid).
  2. Else if `std::env::var("ARLOG_TZ")` is `Ok(v)` and `!v.trim().is_empty()` -> `Some(parse_tz_offset_secs(v.trim())?)` (`EXIT_USAGE` on invalid).
  3. Else `None` (falls back to `config.display_tz`, then `0` UTC).

---

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Invalid `--tz` (e.g. `Asia/Bangkok`, `+15:00`, `+07:60`, `+0700`) | `parse_tz_offset_secs` | Reject before workspace I/O; `EXIT_USAGE` (`2`) | `O(1)` |
| Invalid `ARLOG_TZ` env var | `parse_tz_offset_secs` | Reject before workspace I/O; `EXIT_USAGE` (`2`) | `O(1)` |
| Invalid `"display_tz"` in `.arlog/config.json` | `Config::validate()` | Fail closed (`EXIT_USAGE` in CLI, tool error in MCP) | `O(1)` |
| `--tz` passed to `arlog init` or `arlog update` | Checked before dispatch | `stderr` usage error; `EXIT_USAGE` (`2`) | Zero I/O |
| Malformed `event.ts` with control/ANSI chars + non-zero offset | `format_display_ts` fallback | Sanitized raw string returned; zero panic | `<= 128` B |
| Existing v1.0 `.arlog/config.json` without `"display_tz"` | `#[serde(default)]` | Parses cleanly as `None` (UTC `Z`) | Zero migration |
| Day/month/year rollover (e.g. `2026-12-31T20:00:00Z` at `+07:00`) | `time::OffsetDateTime::to_offset` | Formats `2027-01-01T03:00:00+07:00` accurately | `O(1)` |

---

## 6. Falsifiable Acceptance Oracles

1. **`o1_parse_tz_offset_valid_and_invalid_matrix` (`tests/projector_views.rs`):** Validates `UTC`, `Z`, `+00:00`, `-00:00`, `+07:00`, `+05:30`, `+14:00`, `-12:00`, and rejects `+14:01`, `-12:01`, `+07:60`, `07:00`, `Asia/Bangkok`, empty, and oversized strings.
2. **`o2_projector_converts_tail_markdown_and_handoff_with_rollover` (`tests/projector_views.rs`):** With `TextProjector::with_tz_offset_secs(7 * 3600)`, `2026-12-31T20:30:00Z` renders as `2027-01-01T03:30:00+07:00` across `format_event_line`, `to_markdown_session`, and `to_compact_handoff`, while malformed `ts` with ANSI escapes sanitizes cleanly without panicking.
3. **`o3_cli_config_tz_flag_precedence_and_utc_storage_integrity` (`tests/cli_adapter.rs`):**
   - Setting `"display_tz": "+07:00"` in `.arlog/config.json` renders `+07:00` in `arlog tail`, `arlog report`, and `arlog status --handoff`.
   - `arlog tail --json` still preserves stored UTC `Z`, and `arlog verify` succeeds.
   - `--tz -05:00` overrides `config.json` `display_tz`; invalid `--tz +99:00` exits `2`; `--tz +07:00 init` and `--tz +07:00 update --check` exit `2`.
4. **`o4_hot_reload_updates_projector_display_tz` (`tests/cli_adapter.rs`):** Updating `"display_tz"` in `.arlog/config.json` and calling `WorkspaceRuntime::reload_config_if_changed()` updates `rt.projector` and `rt.query.get_handoff(...)` immediately without reopening the workspace.
5. **Full Quality Gate:** `cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-targets`, `cargo check --locked`, and `src/core/` hexagonal purity check all pass.
