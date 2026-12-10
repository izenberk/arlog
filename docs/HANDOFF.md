# Session Handoff — arlog

### 1. State Snapshot
- **Slice / Goal:** **`v2.1.0` Zero-Knowledge Live Sync Relay & Watcher Ready** — All 4 phases (Slices 26–29) implemented, independently red-team audited & hardened, and OS-verified.
- **Git State:** `main` at `2cdac62` (Slice 26: `0b28d7f`, Slice 27: `521fe05`, Slice 28: `2cdac62`) + uncommitted Slice 29 (`slice-29-relay-sync-watch`) changes ready to commit and tag `v2.1.0`.
- **Stage in Loop:** Slice 29 (`v2.1.0`) implemented, audited, remediated, and ready for final commit/tag/install.

### 2. Completed & Verified
- **Slice 26 (`slice-26-relay-core-root-authority-store`, `0b28d7f`):** `ADR-0009`, pure relay domain & `RelayService`, dedicated workspace root Ed25519 authority (`<keystore>/roots/<ws>.json`, `arlog key init-root|export-root|import-root`), crash-safe versioned atomic snapshot store (`FileRelayStore`), and `arlog serve bootstrap|status`.
- **Slice 27 (`slice-27-relay-http-sse-server`, `521fe05`):** Zero-new-crate HTTP/1.1 + SSE server (`arlog serve run`), strict framing & `X-Arlog-*` auth headers, `RelayEventHub` (`64`-event ring + instant revocation eviction), RAII permits (`<= 32` conns / `<= 24` SSE).
- **Slice 28 (`slice-28-relay-http-client-cli`, `2cdac62`):** Outbound HTTP/1.1 `RelayHttpClient`, `RelaySyncTransport<C>`, `RelaySseStream`, locked `<keystore>/relay_state.json`, and Tier-2 CLI (`--relay` on `sync push|pull|status`, `machine enroll --relay`, `machine revoke --relay`).
- **Slice 29 (`slice-29-relay-sync-watch`, uncommitted):**
  - Pure `WatchState` debounce (`2s` quiet / `10s` max), exponential backoff (`1s..=30s`), and bounded per-peer quarantine (`<= 32` peers) with stale-slot pruning (`src/core/services/watch.rs`).
  - Stat-only BLAKE3 `.arlog/` fingerprinter (`src/adapters/outbound/relay/fingerprint.rs`) excluding local-only files (`config.json`, `lock`, `quarantine/`, `session.md`, `.sync-stage-*`) with symlink fail-closed checks + canonical logical digest helpers.
  - Two-thread `SyncWatcher` (`src/adapters/outbound/relay/watch.rs`): dedicated SSE reader thread (`<= 64`-item bounded wakeup queue, stability-gated reconnect backoff) + single coordinator thread, stop-cancellable HTTP/connect RPCs (`<= 400ms` connect slices), race-free post-pull echo suppression, per-peer quarantine isolation, `pushed_logical` startup catch-up, once-at-startup `Zeroizing` key unlock, and Tier-2 CLI `arlog sync watch --relay <URL> [--passphrase] [--timeout] [--fallback-secs] [--json]`.
  - `v2.1.0` polish: `Cargo.toml`/`Cargo.lock` bumped to `2.1.0` (zero new crates), `skills/arlog-ops/SKILL.md` (`5,444` B `<= 5,500` B / `8 KiB`), `skills/arlog-ops/references/cli.md` (`9,253` B `<= 16 KiB`), and `README.md`.
  - Independent fresh-context read-only red-team audit (`NEEDS HARDENING`: 0 Critical, 5 High, 2 Medium) — all 7 findings remediated and covered by 11/11 tests in `tests/v2_1_relay_watch.rs` + 24/24 unit tests.

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants:** Zero new crates (`ADR-0009`), hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, 100% offline `arlog mcp` (11 tools / 6 read-only), `SKILL.md <= 8 KiB`, `references/cli.md <= 16 KiB`, MCP instructions `<= 2 KiB`, `v1.0–v2.0` BLAKE3 & Git/file sync backward compatibility.
- **Rejected:** Adding `ctrlc`/`signal-hook` or `tokio`/`notify`/`reqwest` crates (violates `ADR-0009` zero-new-crate rule); persisting peer quarantine on disk in `relay_state.json` (unneeded schema/CLI surface; in-memory quarantine auto-clears on new digest or local `machines.json` change); content-hashing `.arlog/` every `250ms` (stat-only metadata fingerprinting + post-pull logical digest echo suppression avoids idle I/O and ping-pong push storms).

### 4. Open Blockers & Unverified Gaps
- None once final OS proofs (`cargo fmt --all -- --check`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo test --all-targets --locked`) pass via `arlog_run_proof`.

### 5. Next Exact Step
Commit Slice 29 (`v2.1.0`), tag `v2.1.0`, push `main` + tag `v2.1.0`, reinstall local binary (`cargo install --path . --force --locked`), and refresh the installed `arlog-ops` skill (`arlog skill install --gemini --force`).
