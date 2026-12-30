# Requirements Brief 45 — Cross-Platform Portability & Modularity Refactor (`v2.5.0`)

- **Status:** FROZEN
- **Release Target:** `v2.5.0` (Phase 3 completion — Slice 45; zero new MCP tools, zero CLI/JSON/wire breaking changes)
- **Origin:** `ADR-0010` Phase 3 (Slice 45), `docs/ROADMAP.md`, and the 6 Engineering Pillars in `docs/BLUEPRINT.md`

## 1. Problem & Success Criteria

Ten adapter and CLI paths currently duplicate architecture-specific numeric Unix open flags and symlink error numbers, breaking portability on non-`x86_64`/`aarch64` Linux and BSD systems and leaving relay state storage without non-blocking FIFO protection. Three subprocess execution paths duplicate process-group lifecycle guards while Windows relies solely on racy external `taskkill` invocations that cannot guarantee grandchild cleanup if the parent exits early or the host process terminates. In core and adapter layers, inbound port traits have drifted behind actual driving-adapter operations, audit and command services expose telescoping multi-overload signatures, and four core/adapter modules have grown to `1,695–2,748` lines.

**Success Criteria:**
1. **Unified Portable Unix Secure-File Handling:** All 10 existing hardcoded Unix non-blocking/no-follow/symlink-error sites (across filestore, policy seal, keystore, sync remote config, relay client state, workspace loader, bundle import, machine passphrase/token readers, and policy CLI) delegate to a single shared secure-file adapter with OS-native portable flags and error matching.
2. **Unified Process-Group & Windows Job-Object Cleanup:** All 3 subprocess runners (proof verifier, git probe/sync, and environment toolchain probe) share a single RAII process-group guard enforcing graceful termination then hard kill on timeout/flood/drop/unwind, and adding kernel-enforced Windows Job Object child-tree containment with safe fallback on restricted nested-job hosts.
3. **Canonical Inbound Ports & Collapsed Signatures:** Inbound command and query ports accurately reflect the driving-adapter surface, telescoping audit and command overloads are replaced cleanly with single option/context inputs, and all in-repo callers and integration tests are updated cleanly without legacy wrapper bloat.
4. **Focused Module Decomposition:** The 4 roadmap-named oversized modules (`command`, `watch`, `audit`, `keystore`) are split into cohesive sub-modules organized by responsibility without changing externally visible behavior.
5. **`v2.5.0` Release Closure:** Package version, changelog, and operator docs are updated for `v2.5.0` with all quality gates and OS-verified proofs green.

## 2. Explicit Non-Goals

- Splitting other ~1,400-line files not listed in Slice 45 (`cli/args`, `filestore/mod`, `mcp/tools`).
- Preserving deprecated/legacy Rust library wrapper signatures for external callers (this project is a CLI/MCP binary whose library surface serves in-repo integration tests).
- Editing human-owned `docs/BLUEPRINT.md` or `AGENTS.md`.
- Changing any CLI flags, exit codes, JSON/YAML/Markdown output schemas, MCP tool schemas, BLAKE3 event hashing, or `ARLOGBN2` sync bundle wire format.
- Adding an async runtime, remote MCP transport, or built-in relay TLS.

## 3. Actors & Trust Model

- **Local CLI & MCP Callers (Tier-1 Agent & Tier-2 Human):** Invoke workspace reads, proof runs, git/toolchain probes, and sync operations concurrently under transactional workspace locks.
- **Untrusted Filesystem Inputs & Subprocess Trees:** Ledger files, policy seals, keystore files, passphrase/token files, sync bundles, and relay state files may be replaced concurrently with symlinks, FIFOs, sockets, or devices. Executed proof/git/toolchain subprocesses may spawn runaway grandchild trees, flood output pipes, hang past timeouts, or attempt to escape cleanup.
- **Restricted Host Environments (Windows Containers / CI Runners):** Windows hosts may already execute inside a restricted outer Job Object that denies nested job assignment; cleanup must degrade safely rather than bricking normal proof execution.

## 4. Core Invariants & Hard Bounds

1. **Pillar & Boundary Preservation:** Strict hexagonal purity in core modules (zero filesystem/process/network/OS imports in core), zero `unsafe` code across the entire crate, `panic = "unwind"` so every RAII process/lock/zeroize drop guard executes on unwind, zero async runtime, and 100% offline MCP.
2. **Dependency Discipline:** Zero new dependencies on Unix (reuse existing OS syscall support); on Windows only, at most one minimal safe OS-binding dependency explicitly approved in the locked spec for kernel-enforced Job Object containment (zero `unsafe` in our codebase).
3. **Uniform Secure-File Invariant:** Every consolidated Unix file-open path MUST reject symlinks (both pre-open and at open time), reject non-regular files (directories, FIFOs, sockets, devices) without blocking on FIFO open, enforce post-open device/inode continuity against TOCTOU swaps, and preserve owner-only permission checks where required.
4. **Hard Numeric Bounds (Preserved Strictly Unchanged):**
   - Proof capture / redaction caps, default/max timeouts (`1..=3600` s), poll interval (`10` ms), graceful-to-hard termination grace window (`200` ms), post-exit pipe drain (`200` ms), and timeout fallback exit code (`124`).
   - Git probe timeouts and output caps; toolchain probe timeout (`5` s) and capture cap.
   - Bounded file read limits across all 10 secure-file paths: passphrase/token files (`<= 4,096` B), config/metadata/seal files (`<= 65,536` B), sync remote config (`<= 131,072` B), relay state (`<= 1,048,576` B), state snapshots (`<= 16,777,216` B), sync bundles (`<= 67,108,864` B).
   - Embedded doc caps: `SKILL.md <= 8,192` B, `references/cli.md <= 16,384` B, MCP `initialize.instructions <= 2,048` B.
5. **Backward Compatibility:** All `v1.0–v2.4` ledgers, seals, keystores, and sync bundles verify and operate identically.

## 5. Failure & Edge-Case Policy

- **Symlink / FIFO / Device / Concurrent Inode Swap on Any Secure-File Path:** Fail closed immediately without blocking or following the symlink, returning the caller's existing typed error taxonomy (invalid input, ledger corruption, keystore error, or policy seal error).
- **Subprocess Timeout, Output Flood, Early Exit, or Unwind/Panic:** Send graceful termination followed after the grace window by hard tree termination, always reaping the child before drop returns so no zombie leader or leaked grandchild remains.
- **Windows Nested/Restricted Job Object Assignment Failure:** Never panic and never leave the child unmonitored; degrade deterministically to best-effort external tree termination plus direct child kill on timeout/flood/drop while preserving normal exit-status reporting.
- **Windows Job Object Creation/Assignment Race After Spawn:** If a child exits before job assignment completes, handle cleanly without false failure; if the child is still alive and job assignment succeeds, kernel kill-on-close guarantees termination on explicit kill, drop, or abrupt host termination.
- **Audit / Command Refactor Parity:** Every existing audit rule, severity threshold, truncation behavior, claim check, completion gate, and error code must produce bit-for-bit identical outcomes before and after refactoring.

## 6. Open Risks / Deferred Decisions

- **Best-Effort Degradation on Restricted Windows Hosts:** On Windows environments that forbid nested job objects, grandchild cleanup falls back to best-effort external tree termination, which cannot guarantee cleanup if the host process itself is abruptly hard-killed (`SIGKILL`-equivalent) (accepted trade-off).
- **Remaining ~1,400-Line Modules:** Splitting `cli/args`, `filestore/mod`, and `mcp/tools` is `DEFERRED` past `v2.5.0`.
- **Native Windows 11 Manual Smoke Check:** Still requires an operator on native Windows 11 (CI on `windows-latest` provides automated multi-OS regression coverage).

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Windows child-tree containment** | Kernel-enforced Windows Job Object via one minimal Windows-only safe OS binding, degrading to best-effort tree kill when nested job assignment is denied | (1) Zero new dependencies using only external `taskkill` (racy, external binary dependency); (2) Fail-closed when nested job assignment fails (breaks restricted CI/containers) | Adds one minimal Windows-only dependency (approved in locked spec) and accepts best-effort degradation on nested-job-restricted hosts. |
| **Internal Rust API compatibility** | Clean canonical replacement of telescoping audit/command signatures and aligned inbound ports, updating all in-repo callers and tests | Keeping legacy/deprecated wrapper methods alongside new canonical APIs | One-time breaking change to internal Rust library signatures (zero CLI/MCP/wire impact). |
| **Secure-file consolidation breadth** | Consolidate all 10 hardcoded Unix flag/error sites (including adding non-blocking FIFO protection to relay client state) | Consolidating only the 4 sites originally noted in roadmap prose | Slightly wider adapter touch surface across CLI and outbound modules, requiring targeted regression tests on all consolidated paths. |
| **Module decomposition boundary** | Split strictly the 4 roadmap-named modules (`command`, `watch`, `audit`, `keystore`) plus the 2 new shared adapters | Also splitting `cli/args`, `filestore/mod`, and `mcp/tools` in the same slice | Leaves three ~1,400-line files unsplit until a future cleanup pass. |
| **`v2.5.0` release & blueprint ownership** | Include `v2.5.0` version/changelog/doc bump in Slice 45 while leaving human-owned `docs/BLUEPRINT.md` untouched | Deferring `v2.5.0` bump to a separate slice or editing human-owned `BLUEPRINT.md` | `docs/BLUEPRINT.md` remains to be updated by the human operator after `v2.5.0` ships. |
