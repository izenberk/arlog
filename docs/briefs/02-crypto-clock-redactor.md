# Requirements Brief: 02 — Crypto Hasher, Monotonic Clock & Secret Redactor

**Status:** LOCKED  
**Slice:** `02-crypto-clock-redactor`  
**Architecture Reference:** `docs/BLUEPRINT.md`

---

## 1. Problem & Success Criteria

Provide the three stateless/in-process driven adapters that guarantee tamper-evident ledger chaining, strictly ordered event identification with dual time representations, and pre-storage secret redaction with hardware-level memory scrubbing. Success is observable when any single-byte alteration to a hashed event fails verification, concurrent intra-process ID generation never duplicates or regresses even under wall-clock backward jumps, and all built-in and custom secret patterns are redacted in linear time with raw input buffers wiped from memory.

## 2. Explicit Non-Goals

- Filesystem persistence, file locking, log rotation, and crash recovery — deferred to Slice `03`.
- OS command execution and allowlist sandboxing — deferred to Slice `04`.
- Cross-process sequence numbering (handled via locked storage state, not the clock adapter) — deferred to Slices `03` and `05`.
- Network time synchronization or cross-machine encryption — excluded from v1.0.

## 3. Actors & Trust Model

- **Core Services (Trusted Callers):** Invoke hasher, clock, and redactor inside write and verification paths via outbound port traits.
- **Event Payloads & Raw Inputs (Untrusted):** Arbitrary user or AI-agent strings up to hard event/snippet limits, potentially containing API keys, private keys, database passwords, adversarial regex inputs (ReDoS payloads), or malformed fields.
- **Custom Redaction Configuration (Semi-Trusted):** User-supplied regex patterns from workspace configuration; treated as untrusted for resource exhaustion and syntax validity.
- **Concurrency Profile:** Multiple threads within a single process (e.g., concurrent MCP request handling or multi-threaded tests) sharing one clock, hasher, and redactor instance safely without data races.

## 4. Core Invariants & Hard Bounds

1. **Deterministic Canonical Hashing:** Computing an event digest over schema version `1` must produce identical output across invocations and platforms for the same event fields plus previous hash, and must never include the event's own output hash field.
2. **Complete Tamper Sensitivity:** Mutating any envelope field (version, ID, sequence, timestamp, session, branch, actor, previous hash) or any payload field must cause hash verification to fail.
3. **Strict Intra-Process ULID Monotonicity:** Successive IDs generated within the same process—even across threads, within the same millisecond, or across backward OS wall-clock jumps—must be strictly increasing in lexicographical order without panicking or blocking indefinitely.
4. **Dual Time Views:** The clock provides both a UTC RFC3339 timestamp string for ledger auditability and monotonic-safe unsigned integer Unix epoch seconds for cross-process rate-guard windows.
5. **Linear-Time Secret Redaction:** All built-in and custom redaction matching executes in linear time relative to input length (immune to exponential backtracking / ReDoS).
6. **Fail-Closed Custom Rules:** Constructing the redactor with any invalid, empty, or over-limit custom pattern must fail closed with a typed error rather than silently skipping the rule.
7. **Referential-Safe Redaction Scope:** Payload redaction scrubs all free-text, command, error, path-summary, rationale, question, option, and proof-output fields while preserving structural lookup keys (task name, request ID, session ID, tool name) so state-machine references remain intact. Full multi-line private key blocks collapse into a single private-key redaction marker.
8. **Hardware Memory Scrubbing:** Raw unredacted text consumed by redaction—and any payload field replaced during redaction—must be overwritten with zeros in memory upon drop, including error and stack-unwind paths.
9. **Hard Bounds:**
   - Maximum event input size: `64 KB` (`65,536` bytes).
   - Maximum proof output snippet: `16 KB` (`16,384` bytes).
   - Maximum custom redaction patterns: `64` patterns, each `<= 256` bytes.
   - Maximum compiled regex memory per custom pattern: `1 MB` (`1,048,576` bytes).
   - Cryptographic digest output length: fixed `64` lowercase hexadecimal characters (256-bit hash).
   - Wall-clock pre-epoch clamping: timestamps prior to Unix epoch clamp to `0` seconds rather than panicking or underflowing.

## 5. Failure & Edge-Case Policy

- **Invalid or Oversized Custom Regex:** Reject redactor initialization with a typed invalid-input error; refuse to operate with partially loaded redaction rules.
- **Tampered or Malformed Event Hash:** Verification returns false (non-matching) cleanly without panicking; non-hex or wrong-length stored hashes never panic during comparison.
- **Unsupported Schema Version in Hasher:** Reject hashing with an unsupported-schema-version error rather than silently hashing unknown layouts.
- **Wall-Clock Backward Jump or Same-Millisecond Burst:** Preserve strict monotonicity by holding/advancing the monotonic generator state rather than failing or emitting out-of-order IDs.
- **Adversarial ReDoS Input (64 KB repeated characters):** Complete redaction in linear time without timeouts or excessive memory growth.

## 6. Open Risks / Deferred Decisions

- Redaction of secrets accidentally embedded inside structural lookup keys (e.g., an agent naming a task after an API key) — consciously `DEFERRED` to preserve task/gate lookup integrity; mitigated by identifier length limits and operator review.
- Constant-time hash comparison vs. standard equality for local tamper checks — `DEFERRED` to `jit-spec` mechanism design (local ledger verification has no remote timing oracle).

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Invalid Custom Redact Rule** | Fail closed on redactor construction with typed error | Warn on stderr and skip broken custom rule | Misconfigured custom regex blocks writes until fixed |
| **Payload Redaction Scope** | Redact all free-text/command/output fields; preserve structural lookup keys (`task`, `request_id`, `session_id`, `tool`) | Redact every string field indiscriminately | Secrets placed inside structural ID keys are not rewritten |
| **Multi-Line Private Keys** | Collapse entire PEM block (`BEGIN` through `END`) into a single private-key redaction marker | Redact only header lines | Multi-line formatting inside leaked keys is lost (desired for safety) |
| **Clock Regression on ULIDs** | Preserve strict intra-process monotonicity by advancing/holding generator state | Fall back to raw regressed wall clock | Temporary millisecond drift from OS wall clock during NTP backward jumps |
