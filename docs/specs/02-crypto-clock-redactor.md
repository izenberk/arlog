# Spec 02: Crypto Hasher, Monotonic Clock & Secret Redactor

## 1. Metadata & Ownership Mode

- **Status:** `LOCKED`
- **Owner Mode:** `agent-delegated`
- **Linked Brief:** `docs/briefs/02-crypto-clock-redactor.md`
- **Target Paths:** `Cargo.toml`, `src/lib.rs`, `src/adapters/mod.rs`, `src/adapters/outbound/{mod.rs, hasher.rs, clock.rs, redactor.rs}`, `tests/crypto_clock_redactor.rs`
- **Approved Crates (ADR-001):** `blake3`, `ulid`, `time` (`features = ["formatting"]`), `parking_lot`, `regex`

## 2. Scope & Explicit Non-Goals

- **In Scope:** Outbound adapter implementations of `Hasher` (`Blake3Hasher`), `Clock` (`SystemClock`), and `Redactor` (`RegexRedactor`), plus module wiring in `src/adapters/outbound/`.
- **Explicit Non-Goals:** Disk persistence, file locking, log rotation, crash recovery (`03`), OS proof execution (`04`), CQRS services (`05`), projector/CLI/MCP (`06`–`08`).

## 3. Public Contracts & Constants

### 3.1 `Blake3Hasher` (`src/adapters/outbound/hasher.rs`)

```rust
pub const HASH_DOMAIN_V1: &[u8] = b"arlog-event-v1\0";
pub const BLAKE3_HEX_LEN: usize = 64;

#[derive(Debug, Default, Clone, Copy)]
pub struct Blake3Hasher;
// impl Hasher for Blake3Hasher
```

### 3.2 `SystemClock` (`src/adapters/outbound/clock.rs`)

```rust
pub struct SystemClock { /* parking_lot::Mutex<MonotonicUlidState> */ }
impl SystemClock {
    pub fn new() -> Self;
    pub fn new_ulid_at(&self, now: std::time::SystemTime) -> String;
}
// impl Default for SystemClock
// impl Clock for SystemClock
```

### 3.3 `RegexRedactor` (`src/adapters/outbound/redactor.rs`)

```rust
pub const MAX_CUSTOM_REGEX_SIZE_BYTES: usize = 1_048_576; // 1 MB per custom pattern
pub const MAX_CUSTOM_DFA_SIZE_BYTES: usize = 1_048_576;   // 1 MB DFA ceiling

#[derive(Debug)]
pub struct RegexRedactor { /* custom_rules: Vec<regex::Regex> */ }
impl RegexRedactor {
    pub fn new(custom_patterns: &[String]) -> Result<Self, ArlogError>;
    pub fn default_rules() -> Self;
    pub fn contains_match(&self, text: &str) -> bool;
}
// impl Redactor for RegexRedactor
```

## 4. Data Layout & Execution Mechanics

### 4.1 Canonical BLAKE3 Transcript (`Blake3Hasher`)
- Reject `event.schema_version != SCHEMA_VERSION_V1` with `ArlogError::UnsupportedSchemaVersion`.
- Feed fields into `blake3::Hasher::new()` in exact order (little-endian fixed widths; every variable-length byte slice prefixed by `(slice.len() as u64).to_le_bytes()`):
  1. Raw domain tag: `b"arlog-event-v1\0"`
  2. `event.schema_version.to_le_bytes()` (2 bytes)
  3. `event.seq.to_le_bytes()` (8 bytes)
  4. Length-prefixed UTF-8 bytes: `event.id`, `event.ts`, `event.session`, `event.branch`, `event.actor`, `event.prev_hash`
  5. Length-prefixed compact JSON bytes of `event.detail` via `serde_json::to_vec(&event.detail)` (deterministic field order; zero `HashMap`s in domain types)
- Output: 64-character lowercase hex string (`hash.to_hex().as_str().to_owned()`). `event.hash` itself is never fed into the transcript.
- `verify_event_hash`: First check `schema_version == SCHEMA_VERSION_V1`, then validate `event.hash.len() == 64` + lowercase ASCII hex + `blake3::Hash::from_hex(&event.hash)` (0 allocations on malformed hash, returning `Ok(false)`), and only then compute the expected digest and compare via `expected == parsed`.

### 4.2 Monotonic ULID & Dual Time (`SystemClock`)
- `MonotonicUlidState` (guarded by `parking_lot::Mutex`) maintains a single authoritative `last: Option<ulid::Ulid>`.
- `new_ulid_at(now)`: Clamp `now` to 48-bit UTC epoch milliseconds (`0` for pre-epoch). If `last` is `None` or `now_ms > prev.timestamp_ms()`, emit `Ulid::from_parts(now_ms, Ulid::new().random())`. Otherwise (same-ms burst or backward clock jump), emit `prev.increment()` or, on 80-bit random overflow, `Ulid::from_parts(prev.timestamp_ms().saturating_add(1), 0)` so every returned ULID strictly satisfies `next > prev` with zero desync or panics.
- `utc_rfc3339`: Format `time::OffsetDateTime::now_utc()` with nanoseconds set to `0` using `time::format_description::well_known::Rfc3339` (e.g. `"2026-10-21T14:20:15Z"`). Never `.unwrap()`.
- `unix_secs`: `u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0)` (pre-epoch timestamps clamp safely to `0`).

### 4.3 Linear-Time Redaction & Zeroize (`RegexRedactor`)
- Built-in rules compiled once via `std::sync::LazyLock` (verified count = 7 in unit tests) in exact precedence order:
  1. Full multi-line PEM private key (`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`) -> `[REDACTED:PRIVATE_KEY]`
  2. Truncated unclosed PEM private key fallback (`(?m)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:\r?\n[A-Za-z0-9+/=]{4,}\r?$)*`) -> `[REDACTED:PRIVATE_KEY]`
  3. Connection-string credentials including empty-username URIs (`(?P<scheme>[a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/@:]*:[^\s/@]+@`) -> `${scheme}[REDACTED:CREDENTIAL]@`
  4. Bearer token (`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}`) -> `Bearer [REDACTED:BEARER_TOKEN]`
  5. `sk-` API keys (`\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b`) -> `[REDACTED:API_KEY]`
  6. GitHub tokens (`\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b`) -> `[REDACTED:GITHUB_TOKEN]`
  7. AWS access keys (`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`) -> `[REDACTED:AWS_KEY]`
  8. Custom patterns (in config order) -> `[REDACTED:CUSTOM]`
- `RegexRedactor::new(custom_patterns)`: Fail-closed check: reject `len > MAX_REDACT_PATTERNS`, empty or `> MAX_PATTERN_BYTES`, any `RegexBuilder` 1 MB size/DFA error, or any compiled pattern matching `""` (empty-string amplification DoS) or `"[REDACTED:CUSTOM]"` (recursive expansion) with `ArlogError::InvalidInput { field: "custom_redact_patterns", .. }`.
- `sanitize_text(raw: Zeroizing<String>) -> String`: Apply built-in then custom replacements (using `Cow::Borrowed` when unmatched, copying out clean result so `raw`'s original buffer is always overwritten with zeros on drop).
- `sanitize_payload(payload: &mut EventDetail)`: For each free-text field (`Intent.goal`, `Rationale.{decision, reason}`, `ToolCall.{target, cmd, summary, err}`, `FileDiff.summary`, `Proof.{cmd, output_snippet}`, `StateUpdate.note`, `HumanRequest.{question, options[*]}`, `HumanDecision.{decision, rationale}`, `SecurityAudit.{attempted_action, reason}`), check `self.contains_match(field)` first; if `false`, return with 0 allocations; if `true`, move via `Zeroizing::new(std::mem::take(field))`, sanitize, and assign back so the raw buffer is scrubbed immediately. Structural keys (`task`, `request_id`, `session_id`, `tool`, `FileDiff.path`) remain untouched.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Tampered envelope or payload field (1-bit flip) | `Blake3Hasher::verify_event_hash` | Return `Ok(false)` | `O(event_bytes)` streaming |
| Concatenation collision (`id="ab", ts="c"` vs `id="a", ts="bc"`) | `u64` length-prefix per field | Produce distinct hashes | `O(1)` extra bytes/field |
| Malformed / non-hex / uppercase / wrong-len `event.hash` | Length + lowercase hex check + `from_hex` | Return `Ok(false)`, never panic | `O(1)` |
| Unsupported `schema_version != 1` in hasher | Schema guard before hashing | Return `UnsupportedSchemaVersion` | 0 allocs |
| Wall-clock backward jump or multi-thread ULID burst | `Mutex<MonotonicUlidState>` + monotonic increment | Strictly increasing ULIDs, zero panics | `O(1)` lock hold |
| Invalid syntax or memory-bomb custom regex (`a{1000000}`) | `RegexBuilder` 1 MB size/DFA cap in `new()` | Fail closed with `InvalidInput` | `<= 1 MB` per pattern |
| 64 KB ReDoS payload (`"a".repeat(65_536)`) | Linear-time DFA/NFA `regex` crate | Completes in milliseconds (`O(n)`) | Bounded linear memory |
| Clean `EventDetail` fields (no secrets) | `contains_match` fast path in `sanitize_payload` | Zero field reallocation | `O(n)` read-only scan |

## 6. Falsifiable Acceptance Oracles

1. **O1 (Deterministic Canonical Hashing & Tamper Sensitivity):** `Blake3Hasher::compute_event_hash` produces a 64-char lowercase hex digest independent of `event.hash`; mutating any envelope field (`schema_version`, `id`, `seq`, `ts`, `session`, `branch`, `actor`, `prev_hash`) or payload field causes `verify_event_hash` to return `Ok(false)`.
2. **O2 (Length-Prefix Collision Resistance & Malformed Hash Safety):** Events with shifted field boundaries (`id="ab", session="c"` vs `id="a", session="bc"`) yield distinct hashes; `verify_event_hash` returns `Ok(false)` on `""`, `"not-hex"`, uppercase hex, and 63/65-char hashes; `schema_version = 2` returns `UnsupportedSchemaVersion`.
3. **O3 (Strict ULID Monotonicity Under Regression & Concurrency):** `SystemClock::new_ulid_at` produces strictly increasing ULIDs (`u1 < u2 < u3`) across same-millisecond calls and a 10-second backward jump; 8 threads generating 1,000 ULIDs each produce 8,000 unique valid 26-char ULIDs with zero panics; `utc_rfc3339` ends in `'Z'` and `unix_secs() > 0`.
4. **O4 (Built-In Secret Redaction & Multi-Line PEM):** `RegexRedactor::default_rules().sanitize_text(...)` redacts multi-line PEM blocks to `[REDACTED:PRIVATE_KEY]`, preserves scheme & host in `postgres://alice:s3cr3t@db.local:5432/app` -> `postgres://[REDACTED:CREDENTIAL]@db.local:5432/app`, and redacts `Bearer ...`, `sk-...`, `ghp_...`, and `AKIA...` tokens.
5. **O5 (Fail-Closed Custom Rules):** `RegexRedactor::new` accepts valid custom rules and replaces matches with `[REDACTED:CUSTOM]`; rejects invalid regex (`"[unclosed"`), empty pattern, 257-byte pattern, 65 patterns, and memory-bomb pattern (`"a{1000000}"`) with `ArlogError::InvalidInput { field: "custom_redact_patterns", .. }`.
6. **O6 (Payload Redaction Scope & Structural Key Preservation):** `sanitize_payload` redacts secrets in free-text/command/output fields across `EventDetail` variants while leaving `task`, `request_id`, `session_id`, `tool`, and `FileDiff.path` unchanged; clean fields remain unmodified with zero panics.
7. **O7 (ReDoS Bound):** Sanitizing a 64 KB adversarial repeated-character payload with built-in + custom rules completes cleanly well under 1 second.
