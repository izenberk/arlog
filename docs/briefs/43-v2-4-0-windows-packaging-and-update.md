# Requirements Brief 43 — `v2.4.0` Windows Release Packaging, `install.ps1` & Cross-Platform `arlog update`

- **Status:** FROZEN
- **Release Target:** `v2.4.0` (Phase 2 completion — bumps crate version `2.3.3` -> `2.4.0`; zero new MCP tools; zero new transitive crates)
- **Origin:** `ADR-0010` Phase 2 (Slice 43), `ADR-0004` (amended), `docs/ROADMAP.md`, and the 6 Engineering Pillars in `docs/BLUEPRINT.md`

## 1. Problem & Success Criteria

Windows users currently cannot install prebuilt `arlog` binaries via GitHub Releases, have no native PowerShell installer, and cannot upgrade in-place via `arlog update` (which currently hardcodes Linux/macOS `.tar.gz`, external `sha256sum`/`shasum`, POSIX `/dev/null`, and Unix-only atomic `rename`). Completing Slice 43 also finishes Phase 2 (`v2.4.0`).

**Success Criteria:**
1. **Windows Release Packaging:** GitHub Release automation builds `x86_64-pc-windows-msvc` as `arlog-x86_64-pc-windows-msvc.zip` (containing `arlog.exe`, `README.md`, and `LICENSE`, while adding `LICENSE` consistently to all Unix `.tar.gz` archives), verifies tests with `--locked`, computes SHA-256 digests into the combined `SHA256SUMS.txt`, and publishes both `.tar.gz` and `.zip` archives alongside `SHA256SUMS.txt`.
2. **PowerShell Installer (`install.ps1`):** A standalone, non-admin Windows installer downloads the pinned or latest `arlog-x86_64-pc-windows-msvc.zip` and `SHA256SUMS.txt` over TLS 1.2+ HTTPS from GitHub Releases, validates strict SemVer tags and unique SHA-256 checksums, verifies the extracted `arlog.exe` is a regular non-reparse file within bounds, installs safely to `%LOCALAPPDATA%\arlog\bin` by default (overridable via `-InstallDir`/`ARLOG_INSTALL_DIR` and `-Version`/`ARLOG_VERSION`), smoke-tests `arlog.exe --version`, and leaves User `PATH` untouched by default (printing copy-paste instructions, with an explicit opt-in `-AddToPath` switch that safely updates only User `PATH`).
3. **Cross-Platform `arlog update` & `ADR-0004` Amendment:** `ADR-0004` is amended to permit in-process pure-Rust SHA-256 verification (zero new transitive dependencies) across all platforms and Windows inbox `curl.exe` + `tar.exe` resolved preferentially from `%SystemRoot%\System32`. `arlog update` supports `x86_64-pc-windows-msvc` `.zip` archives, uses `NUL` instead of `/dev/null` on Windows, verifies SHA-256 in-process before invoking extraction, validates regular non-symlink extracted binaries and `--version` output, and replaces a running `arlog.exe` via synchronous rename-aside (`arlog.exe` -> `arlog.exe.old`) with automatic rollback on failure and next-run cleanup (plus immediate deletion when `.old` is unlocked, such as `--install-dir`).
4. **`v2.4.0` Release Wrap-Up & Docs Parity:** Bump package version to `2.4.0`, add the `v2.4.0` `CHANGELOG.md` entry covering Slices 40–43, update `README.md`, `docs/guides/cli-reference.md`, `docs/ROADMAP.md`, and `skills/arlog-ops/references/cli.md` (preserving `<= 16,384 B` and `SKILL.md <= 5,500 B` slim target / `<= 8,192 B` hard cap). Keep human-owned `docs/BLUEPRINT.md` untouched.

## 2. Explicit Non-Goals

- `aarch64-pc-windows-msvc` prebuilt binaries (`DEFERRED`).
- Authenticode code signing, WinGet/Scoop/Chocolatey manifests, or MSI installers (`DEFERRED`).
- Detached background processes, scheduled tasks, or `MoveFileExW` delete-on-reboot calls to remove `arlog.exe.old` on Windows (preserves daemonless Portability and zero-`unsafe` Safety).
- Exposing `arlog update` in `src/core/` or `arlog mcp`, or adding background update checks to any other `arlog` command.
- Modifying `docs/BLUEPRINT.md` (human-owned per `AGENTS.md`) or adding new transitive crates / TLS / ZIP decompression stacks.
- Bundling Slice 44–45 filestore scaling or portability refactors.

## 3. Actors & Trust Model

- **Tier-2 Human Operator (trusted local CLI / PowerShell caller):** Invokes `arlog update` or `install.ps1` explicitly; controls `-InstallDir`/`--install-dir`, `-Version`/`--version`, and opt-in `-AddToPath`.
- **Remote GitHub Release Endpoints & Downloaded Artifacts (untrusted inputs):** Redirect URLs, `SHA256SUMS.txt`, `.tar.gz`/`.zip` archives, extracted files, and `--version` stdout are all treated as hostile until validated.
- **Local Working Directory / Workspace (untrusted on Windows):** `arlog update` MUST NOT allow an attacker-controlled `curl.exe` or `tar.exe` in CWD or a cloned repository to hijack tool resolution on Windows.
- **Concurrency:** Single-invocation synchronous CLI workflow. If another `arlog` process holds a lock on `arlog.exe.old` (or the target file cannot be renamed), `arlog update` fails closed before mutating the live binary.

## 4. Core Invariants & Hard Bounds

1. **Zero Core/MCP Exposure & Zero `unsafe`:** All update logic remains strictly inside the Tier-2 CLI adapter; `#![forbid(unsafe_code)]`, `panic = "unwind"`, zero async runtime, and zero new transitive dependencies remain intact.
2. **Strict HTTPS Origin Pinning:** Only `https://github.com/izenberk/arlog/releases/...` URLs are permitted (TLS 1.2+ on `install.ps1`, `--proto =https --proto-redir =https` on `curl`).
3. **Hard Numeric Bounds (Uniform Across Platforms & `install.ps1`):**
   - Release tag: strict `v<major>.<minor>.<patch>`, `<= 32` ASCII bytes, max 8 digits per component.
   - `SHA256SUMS.txt`: `<= 65,536` bytes (`64 KiB`), valid UTF-8, exact unique 64-hex SHA-256 entry for the target archive.
   - Archive & extracted binary: `1..=33,554,432` bytes (`32 MiB`).
   - Network timeouts: connect `<= 10 s`, total `<= 60 s` per request.
   - Embedded docs caps: `SKILL.md <= 8,192 B` (`<= 5,500 B` slim target), `references/cli.md <= 16,384 B`, MCP `initialize.instructions <= 2,048 B`.
4. **Verify-Before-Extract & Smoke-Test-Before-Swap:** In-process SHA-256 verification MUST succeed before any extraction tool reads the archive; regular non-symlink/non-reparse file checks, bounded copy, and exact staged `--version` match MUST succeed before touching the live binary.
5. **Deterministic Windows Swap & Rollback:** Before renaming live `arlog.exe` -> `arlog.exe.old`, remove any unlocked stale `arlog.exe.old` (failing closed if still locked). After moving live -> `.old`, if moving staged -> live fails, attempt immediate rollback (`.old` -> live) and report clearly if rollback also fails. Never leave partial writes or temp files behind.
6. **Least-Surprise `install.ps1` Host State:** Default install dir is `%LOCALAPPDATA%\arlog\bin`. User `PATH` is never mutated unless `-AddToPath` is explicitly passed; System `PATH` is never mutated.

## 5. Failure & Edge-Case Policy

- **Invalid flags / malformed tag / forbidden `--workspace`/`--branch`/`--tz`:** Fail closed with `EXIT_USAGE` (`2`) before any network or disk I/O.
- **Untrusted URL, bad redirect tag, missing/duplicate-conflicting/oversized `SHA256SUMS.txt`, SHA-256 mismatch, missing/zero-byte/oversized/symlink-or-reparse extracted binary, or `--version` mismatch:** Fail closed with `EXIT_INTEGRITY` (`3`), leaving the existing binary byte-for-byte untouched and cleaning staging temp files.
- **Missing Windows inbox `curl.exe` or `tar.exe`, network timeout/HTTP error, unwritable install dir, or locked `arlog.exe.old` blocking swap:** Fail closed with `EXIT_ERROR` (`1`) and an actionable remediation message, leaving the existing binary intact.
- **In-place Windows update leaves locked `arlog.exe.old`:** Succeed with `EXIT_OK` (`0`) after `arlog.exe` is replaced, and emit a concise notice that `arlog.exe.old` will be cleaned up automatically on the next `arlog update`.
- **Same-version without `--force` or `--check` mode:** Short-circuit with `EXIT_OK` (`0`) without downloading archives or mutating disk.

## 6. Open Risks / Deferred Decisions

- **Native Windows 11 end-to-end smoke test (`westride-learn` live `npm test` proof + `v2_3_2_windows_node_hardening`):** Must be executed on native Windows 11 PowerShell by the operator (in addition to `windows-latest` CI in `.github/workflows/ci.yml`) before tagging `v2.4.0`.
- **Windows ARM64 (`aarch64-pc-windows-msvc`):** `DEFERRED` until demand and native CI runner coverage warrant it.
- **Authenticode signing & package managers (WinGet/Scoop):** `DEFERRED`.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **SHA-256 & `.zip` verification on Windows (`ADR-0004`)** | In-process pure-Rust SHA-256 across all OSes + Windows System32 `curl.exe` & `tar.exe` (post-SHA256 extraction) | (1) External `certutil.exe` (EDR alerts & locale fragility); (2) PowerShell subprocess (shell wrapper & slow startup); (3) Full in-process ZIP crate stack (binary bloat) | Amends `ADR-0004` to allow one direct pure-Rust SHA-256 dependency (already transitive, zero new transitive crates) and requires Windows 10 1803+ / 11 inbox `curl.exe` and `tar.exe`. |
| **Windows running-`.exe` replacement** | Synchronous rename-aside (`arlog.exe` -> `arlog.exe.old`) with rollback + next-run cleanup | Detached background cleanup helper process or `MoveFileExW` (`unsafe`) | In-place Windows updates leave one harmless `arlog.exe.old` sibling file until the next `arlog update` or manual removal. |
| **`install.ps1` `PATH` mutation policy** | Never mutate `PATH` by default; print instructions and offer explicit opt-in `-AddToPath` (User `PATH` only) | Silently auto-append to User `PATH` by default (with `-NoModifyPath` opt-out) | Fresh Windows installs require one extra copy-paste command or passing `-AddToPath` before `arlog` resolves in a new shell. |
| **Release archive layout** | Add `LICENSE` alongside `README.md` and binary across all Unix `.tar.gz` and Windows `.zip` archives | Keep `README.md` only without `LICENSE` | Slightly larger release tarballs (~1 KiB) for complete MIT license bundling. |
