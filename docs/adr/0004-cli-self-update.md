# ADR-0004: Narrow Tier-2 CLI Carve-Out for Checksum-Verified `arlog update`

- **Status:** ACCEPTED
- **Date:** 2026-12-03
- **Amends:** ADR-002 (Local-First & Zero Networking)
- **Related Brief:** `docs/briefs/10-cli-update-command.md`

## Context

ADR-002 prohibits networking, remote sync, and async runtimes in `arlog` v1.0 so execution ledgers remain strictly local, deterministic, and offline-safe. However, once `arlog` is installed globally as a standalone binary across machines, operators benefit from a single built-in `arlog update` command rather than re-running remote shell scripts.

## Decision

Allow a strictly bounded, **human-initiated Tier-2 CLI exception** (`arlog update`) subject to all of the following non-negotiable constraints:

1. **Zero Core / MCP Exposure:** `src/core/` remains 100% free of networking, filesystem, and process dependencies, and `arlog mcp` NEVER exposes any update tool or network behavior.
2. **Explicit Invocation Only:** Normal `arlog` commands (`init`, `status`, `report`, `prove`, `verify`, `tail`, `mcp`, etc.) perform zero background update checks or network I/O.
3. **Zero New Crates (ADR-001 Preserved):** `arlog update` invokes system `curl` (HTTPS-only, pinned to `https://github.com/izenberk/arlog/releases/...`), `sha256sum`/`shasum`, and `tar` directly with no shell wrapper, keeping `Cargo.toml` unchanged and avoiding TLS/HTTP crate bloat.
4. **Fail-Closed Integrity & Atomic Swap:** Every downloaded archive must pass exact SHA-256 verification against `SHA256SUMS.txt` and a staged `--version` smoke-test before atomically replacing the binary via same-directory temp file + `rename`.

## Consequences

- Operators get ergonomic, checksum-verified upgrades via `arlog update` / `arlog update --check` / `arlog update --version vX.Y.Z`.
- Ledger integrity, offline operation, hexagonal purity, and minimal binary size (~3.6 MB) remain completely intact.
- Host systems running `arlog update` must have `curl`, `tar`, and `sha256sum` or `shasum` available on `PATH` (otherwise `arlog update` fails closed cleanly with an actionable diagnostic).
