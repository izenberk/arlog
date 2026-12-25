# ADR-0004: Narrow Tier-2 CLI Carve-Out for Checksum-Verified `arlog update`

- **Status:** ACCEPTED (Amended 2026-12-25 for Cross-Platform Windows Support in `v2.4.0`)
- **Date:** 2026-12-03 (Amended 2026-12-25)
- **Amends:** ADR-002 (Local-First & Zero Networking)
- **Related Briefs:** `docs/briefs/10-cli-update-command.md`, `docs/briefs/43-v2-4-0-windows-packaging-and-update.md`

## Context

ADR-002 prohibits networking, remote sync, and async runtimes in `arlog` v1.0 so execution ledgers remain strictly local, deterministic, and offline-safe. However, once `arlog` is installed globally as a standalone binary across machines, operators benefit from a single built-in `arlog update` command rather than re-running remote shell scripts.

In `v2.4.0` (Slice 43), `arlog` added prebuilt Windows (`x86_64-pc-windows-msvc` `.zip`) distribution and cross-platform `arlog update` support. Windows 10/11 ships inbox `curl.exe` and `tar.exe` (bsdtar, which extracts `.zip`) in `%SystemRoot%\System32`, but does not ship `sha256sum`/`shasum`, and NTFS forbids overwriting a running `.exe` in place.

## Decision

Allow a strictly bounded, **human-initiated Tier-2 CLI exception** (`arlog update`) subject to all of the following non-negotiable constraints:

1. **Zero Core / MCP Exposure:** `src/core/` remains 100% free of networking, filesystem, and process dependencies, and `arlog mcp` NEVER exposes any update tool or network behavior.
2. **Explicit Invocation Only:** Normal `arlog` commands (`init`, `status`, `report`, `prove`, `verify`, `tail`, `mcp`, etc.) perform zero background update checks or network I/O.
3. **Minimal Dependencies & Zero Shell Wrappers (ADR-001 Preserved):**
   - `arlog update` invokes system `curl` / Windows System32-preferred `curl.exe` (HTTPS-only, pinned to `https://github.com/izenberk/arlog/releases/...`) and `tar` / Windows System32-preferred `tar.exe` directly with no shell wrapper, avoiding TLS/HTTP and full archive crate bloat.
   - *(2026-12-25 Amendment)* SHA-256 checksum verification runs **in-process** via streaming pure-Rust `sha2 = "0.10"` (already present transitively in `Cargo.lock`, adding **zero** new transitive crates and ~0 binary bloat), eliminating external `sha256sum`/`shasum`/`certutil` host dependencies across Linux, macOS, and Windows.
   - On Windows, inbox `curl.exe` and `tar.exe` are resolved preferentially from `%SystemRoot%\System32` (never CWD/workspace) to prevent binary shadowing.
4. **Fail-Closed Integrity & Safe Replacement:** Every downloaded archive must pass exact in-process SHA-256 verification against `SHA256SUMS.txt` *before* extraction, regular non-symlink file validation, and a staged `--version` smoke-test before replacing the binary:
   - **Unix:** Atomic same-directory temp file + `rename`.
   - **Windows:** Synchronous rename-aside (`arlog.exe` -> `arlog.exe.old`, failing closed if a prior locked `.old` cannot be removed) + staged move into `arlog.exe` + immediate rollback on failure + best-effort/next-run `.old` cleanup (zero detached helper processes, zero `unsafe` Win32 APIs).

## Consequences

- Operators get ergonomic, checksum-verified upgrades across Linux, macOS, and Windows via `arlog update` / `arlog update --check` / `arlog update --version vX.Y.Z`.
- Ledger integrity, offline operation, hexagonal purity, `#![forbid(unsafe_code)]`, and minimal binary size remain completely intact.
- Host systems running `arlog update` need only `curl` and `tar` (built into macOS, standard Linux, and Windows 10 1803+ / 11 `System32`); in-place Windows updates leave a single `arlog.exe.old` sibling file until the next `arlog update` cleans it up.
