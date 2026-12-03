# Requirements Brief: 10 — Tier-2 CLI Self-Update Command (`arlog update`)

**Status:** LOCKED  
**Slice:** `10-cli-update-command`  
**Architecture Reference:** `docs/BLUEPRINT.md`, `docs/adr/0004-cli-self-update.md`

---

## 1. Problem & Success Criteria

Provide a first-class, checksum-verified self-update command (`arlog update`) in the Tier-2 human CLI so operators can upgrade `arlog` directly from their terminal without remembering or piping remote shell scripts. Success is observable when `arlog update --check` compares the installed version against the latest GitHub Release tag without touching disk, `arlog update` (and `arlog update --version <TAG>`) downloads the platform-matched archive and `SHA256SUMS.txt` over HTTPS, verifies the SHA-256 digest before extraction, smoke-tests the staged binary (`--version`), and atomically replaces the resolved executable path (or `--install-dir <DIR>` target) with zero new runtime dependencies and zero exposure to core services or MCP agents.

## 2. Explicit Non-Goals

- Exposing `update` over MCP or allowing AI agents to trigger self-updates — strictly human Tier-2 CLI only.
- Automatic background update checks on normal commands (`status`, `prove`, `mcp`, etc.) — `arlog` performs zero network I/O unless the human explicitly runs `arlog update`.
- Ledger/workspace interaction (`--workspace`, `--branch`, or writing `.arlog/` events) — `arlog update` operates purely on the binary installation and works outside any `.arlog/` directory.
- Supporting arbitrary custom download mirrors/URLs or non-HTTPS endpoints — release downloads are pinned to official GitHub Releases for `izenberk/arlog`.
- Windows self-replacement mechanics or signature verification beyond GitHub Releases SHA-256 checksums (`minisign`/`cosign`) — deferred to future releases.

## 3. Actors & Trust Model

- **Human Operator (Tier-2 Local Terminal):** Explicitly invokes `arlog update` to inspect or upgrade the local `arlog` binary.
- **Remote Network & Release Artifacts (Untrusted External Inputs):** HTTP redirects, `SHA256SUMS.txt`, downloaded `.tar.gz` archives, and extracted files are treated as hostile until verified. Downloads enforce HTTPS-only transport and redirects, strict file-size caps, strict release-tag syntax, exact SHA-256 digest verification, single-entry archive extraction, symlink rejection, and a pre-swap executable smoke test.
- **Local Filesystem Boundary:** Atomic replacement stages the new binary as a temporary sibling file inside the destination directory before setting executable permissions and renaming over the target, preventing partial/corrupt binaries on crash or permission failure.

## 4. Core Invariants & Hard Bounds

1. **Strict Scope & Authority Isolation:**
   - `update` lives exclusively in the CLI inbound adapter; core domain/services remain 100% network-free and OS-free, and `arlog mcp` never exposes any update capability.
   - Global `--workspace` and `--branch` flags are rejected on `arlog update` with usage error (`exit 2`).
2. **Command Surface & Flags:**
   - `arlog update`: resolves the latest release tag; if already equal to the running version (and `--force` is not set), reports up-to-date and exits `0` without downloading the archive.
   - `--version <TAG>`: pins an exact release tag (`v<major>.<minor>.<patch>`), bypassing latest-tag resolution.
   - `--check`: resolves and prints current vs. target release version without downloading the archive or modifying any file.
   - `--force`: downloads and reinstalls even when the target version matches the installed version.
   - `--install-dir <DIR>`: overrides the destination directory instead of replacing the canonical path of the currently executing binary.
3. **Integrity & Atomic Swap Invariants:**
   - Never extract or install an archive unless its computed SHA-256 digest exactly matches the corresponding entry in `SHA256SUMS.txt`.
   - Extract only the single `arlog` binary entry into an isolated temporary directory; reject extracted symlinks or non-regular files.
   - Execute the staged binary with `--version` and verify clean `exit 0` with expected version output before performing the atomic same-directory rename.
4. **Hard Bounds:**
   - Release tag format: strict `v<major>.<minor>.<patch>` ASCII digits only, `<= 32` bytes (rejects slashes, query strings, `..`, whitespace, or control chars).
   - Network timeouts: connect timeout `10` seconds; total request timeout `60` seconds.
   - Download ceilings: `SHA256SUMS.txt <= 65,536` bytes (`64 KiB`); release archive `<= 33,554,432` bytes (`32 MiB`); extracted binary `<= 33,554,432` bytes (`32 MiB`).
   - Transport protocol: HTTPS only for both initial requests and redirects (`https://github.com/izenberk/arlog/releases/...`).

## 5. Failure & Edge-Case Policy

- **Invalid `--version` Tag or Invalid Flags (`--workspace` / `--branch` / `--check --force` conflict if disallowed):** Fail closed with diagnostic on `stderr` and `exit 2` before any network or disk I/O.
- **Missing Required OS Tools (`curl`, `tar`, or both `sha256sum` and `shasum`):** Fail closed with actionable `stderr` message and `exit 1`.
- **Network Error, Timeout, Non-HTTPS Redirect, or Oversized Download:** Clean up temporary directory automatically, leave existing binary untouched, emit diagnostic on `stderr`, and `exit 1`.
- **SHA-256 Mismatch or Missing Entry in `SHA256SUMS.txt`:** Refuse extraction/install, clean up temp files, emit integrity failure on `stderr`, and `exit 3`.
- **Extracted File Missing / Symlink / Fails `--version` Smoke Test:** Abort before swap, delete staged files, leave existing binary untouched, and `exit 3` (integrity) or `1` (runtime).
- **Destination Directory Missing or Unwritable (Permission Denied):** Fail cleanly before overwriting existing binary, emit `stderr` diagnostic suggesting `--install-dir` or permissions check, and `exit 1`.
- **Unsupported Host Architecture/OS:** Fail closed before network I/O with `stderr` diagnostic recommending source build and `exit 1`.

## 6. Open Risks / Deferred Decisions

- Cryptographic release signing (`minisign` / Sigstore `cosign`) beyond SHA-256 verification over HTTPS — `DEFERRED` to post-v1.x.
- Windows executable self-replacement (rename-while-running semantics) — `DEFERRED` until Windows release artifacts are published.
- Built-in pure-Rust HTTP/TLS/tar/SHA-256 implementation — `DEFERRED` (external OS tools avoid breaking ADR-001 minimalism).

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Network & Verification Engine** | Invoke system `curl`, `sha256sum`/`shasum`, and `tar` directly (no shell wrapper, zero new crates) | Bundle HTTP/TLS/tar/SHA-256 Rust crates inside binary | Requires `curl`, `tar`, and `sha256sum`/`shasum` on host PATH in exchange for keeping binary ~3.6 MB and zero new crates |
| **ADR-002 Local-First Carve-Out** | Permit outbound HTTPS strictly inside explicit human-initiated Tier-2 CLI `arlog update` (documented in ADR-0004) | Ban `arlog update` permanently; allow network in core/MCP | Narrow, auditable CLI-only network capability while keeping core, MCP, and all ledger operations 100% offline |
| **Install Target Resolution** | Atomically replace canonical `current_exe` target path (with optional `--install-dir <DIR>` override) | Hardcode `~/.local/bin/arlog` unconditionally | Slightly more path/symlink resolution logic, preventing stale-binary PATH confusion |
| **Latest Version Resolution** | Resolve GitHub `releases/latest` HTTPS redirect URL directly | Poll GitHub REST API JSON endpoint | Relies on GitHub's standard `/releases/latest` redirect path in exchange for zero unauthenticated API rate-limit failures and zero JSON schema coupling |
