# Session Handoff — arlog

### 1. State Snapshot
- **Release / Goal:** **`v2.1.0` Shipped & Live-Dogfooded** — Zero-Knowledge Live Sync Relay (`arlog serve`) and Foreground Watcher (`arlog sync watch`) released at tag `v2.1.0` (`9bb10e4`), installed locally (`arlog 2.1.0`), and validated against a real VPS + Tailscale relay (`arlog-wp`).
- **Git State:** `main` at `9bb10e4` (`tag: v2.1.0`, `origin/main`) + post-release documentation cleanup (`README.md`, `docs/HANDOFF.md`, and pruned completed `v1.4–v2.1` briefs/specs).
- **Stage in Loop:** Post-release maintenance & doc cleanup complete; ready for next roadmap slice or dogfood patch (`v2.1.1` / `v2.2`).

### 2. Completed & Verified
- **`v2.1.0` (`9bb10e4`, Slices 26–29, `ADR-0009`):**
  - Pure relay core, dedicated workspace root Ed25519 authority (`<keystore>/roots/<ws>.json`), crash-safe versioned atomic snapshot store (`FileRelayStore`), and `arlog serve bootstrap|status` (`0b28d7f`).
  - Zero-new-crate HTTP/1.1 + SSE relay server (`arlog serve run`), strict framing, `RelayEventHub`, and RAII connection/SSE permits (`521fe05`).
  - Outbound HTTP/1.1 relay `SyncTransport` client, SSE notification stream, locked `<keystore>/relay_state.json`, and Tier-2 CLI `--relay` + `machine enroll|revoke --relay` (`2cdac62`).
  - Foreground live watcher (`arlog sync watch --relay`), stat-only `.arlog/` fingerprinter (`250ms` scan, `2s` quiet / `10s` max debounce), per-peer quarantine, once-at-startup `Zeroizing` passphrase unlock, and `v2.1.0` release polish (`9bb10e4`).
- **Post-Release Dogfooding & Docs Cleanup:**
  - Verified live VPS (`systemd` + Tailscale + UFW `tailscale0` rule) + workstation (`arlog-wp`) enrollment and E2EE snapshot sync.
  - Updated `README.md` with the 3-party zero-knowledge model, user-owned `~/.arlog/relay`, `http://`-only transport & UFW/`systemd` guidance, Machine B onboarding (`--admin-seq 2`), multi-project isolation, and Option B → Option A migration notes.
  - Pruned completed `v1.4–v2.1` briefs (`docs/briefs/21,22,26`) and specs (`docs/specs/21–29`); permanent ADRs remain in `docs/adr/`.

### 3. Settled Invariants & Rejected Approaches (Do Not Retry)
- **Invariants:** Zero new crates (`ADR-0009`), hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, 100% offline `arlog mcp` (11 tools / 6 read-only), `SKILL.md <= 8 KiB`, `references/cli.md <= 16 KiB`, MCP instructions `<= 2 KiB`, `v1.0–v2.0` BLAKE3 & Git/file sync backward compatibility.
- **Rejected:** Adding `tokio`/`reqwest`/`notify`/`ctrlc`/`signal-hook` crates (`ADR-0009`); exposing `arlog serve` directly on a public IP or adding `https://` to the zero-dep client (front with Tailscale/WireGuard/SSH tunnel); persisting peer quarantine on disk in `relay_state.json`.

### 4. Candidate Follow-Ups (Unscheduled)
- Optional local `.arlog/config.json` ergonomics (`default_relay` URL and/or `disable_git_sync` fail-closed toggle) if desired for `v2.1.1` / `v2.2`.
- Human-owned doc refresh (only on explicit human approval): update `AGENTS.md` `v1.x` header/boundary #2 note to reference `ADR-0008`/`ADR-0009`.

### 5. Next Exact Step
Commit and push the documentation cleanup commit on `main`, and (optional) complete home laptop onboarding against the live VPS relay (`http://100.66.144.37:8787`) followed by one-time `arlog machine trust` on `arlog-wp`.
