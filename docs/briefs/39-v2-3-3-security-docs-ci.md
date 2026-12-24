# Requirements Brief 39 — `v2.3.3` Security Hardening, Docs Sync & Multi-OS CI

- **Status:** FROZEN
- **Release Target:** `v2.3.3` (completes Phase 1 patch release: Slices 38–39; zero new crates, zero new MCP tools)
- **Origin:** Post-`v2.3.2` codebase audit & `ADR-0010` Phase 1 (Slice 39)

## 1. Problem & Success Criteria

Four remaining hardening, packaging, and verification gaps block a clean `v2.3.3` release: policy seal verification opens files without symlink-free open semantics, inode continuity, or Unix permission checks, while `allowlist` auto-seal and `policy seal|status` run outside `.arlog/lock`; `--wrap-passphrase` and `--lock-passphrase` can only be passed on CLI argv (exposing secrets via process listings and shell history); CI runs only on release tags on Ubuntu without PR/push or Windows/macOS coverage; and package metadata, `LICENSE`, `skills/arlog-ops/references/cli.md`, `CHANGELOG.md`, `docs/BLUEPRINT.md`, and `AGENTS.md` have drifted from the `v2.3.x` codebase.

**Success Criteria:**
1. Policy seal reads reject symlinks without following them, verify device/inode continuity and regular-file type on the opened handle, enforce Unix owner-only permissions on the seal file and non-group/world-writable non-symlink semantics on its parent directory, and hold `.arlog/lock` across `allowlist` config updates + auto-seal (rolling back `config.json` on mandatory seal failure), `init` auto-seal, `policy seal` (exclusive), and `policy status` (shared).
2. All three passphrase roles (`--passphrase`, `--wrap-passphrase`, `--lock-passphrase`) support secret-free inputs via dedicated environment variables (`ARLOG_PASSPHRASE`, `ARLOG_WRAP_PASSPHRASE`, `ARLOG_LOCK_PASSPHRASE`), `--*-file` paths, and `--*-stdin` flags with strict mutual-exclusion and single-stdin-consumer enforcement while preserving silent backward compatibility for existing argv flags.
3. A GitHub Actions CI workflow runs formatting checks on `ubuntu-24.04`, MSRV `1.88.0` compilation check on `ubuntu-24.04`, and strict lint + locked test suites across `ubuntu-24.04`, `windows-latest`, and `macos-15` on PRs and pushes to `main`; the release workflow also enforces `--locked` tests.
4. Package metadata (`version = "2.3.3"`, `rust-version = "1.88"`, `license = "MIT"`, description, repository, readme), root MIT `LICENSE` (`Copyright (c) 2026 izenberk`), `skills/arlog-ops/references/cli.md`, `CHANGELOG.md`, `docs/BLUEPRINT.md` (folding Slices 37–38), `AGENTS.md` (`v2.x`), and pruning of `docs/{briefs,specs}/37-v2-3-2-windows-node-hardening.md` are synchronized within all embedded size caps.

## 2. Explicit Non-Goals

- Adding new third-party dependencies, new MCP tools, or new top-level CLI subcommands.
- Changing BLAKE3 hash-chain or `ARLOGBN2` snapshot wire formats, or modifying Slice 38 core/MCP logic.
- Windows release `.zip` packaging, PowerShell installer, and Windows `arlog update` (deferred to Slice 43).
- Consolidating duplicated Unix low-level open helpers onto a shared cross-platform module (deferred to Slice 45).
- Operator CLI parity features (`audit`, `proof-detail`, `session list/archive`, `suite` commands — deferred to Slices 40–42).

## 3. Actors & Trust Model

- **Tier-2 Human Operator (trusted CLI authority):** Runs `init`, `allowlist`, `policy`, `machine`, `key`, and `sync` commands interactively or from automation scripts; expects secret inputs never to leak into process argv or persist in memory.
- **Local Unprivileged Host User / Symlink Attacker (hostile):** May attempt symlink races, file replacement in writable directories, or reading CLI argv on multi-user systems.
- **Tier-1 Agent (offline MCP, untrusted inputs):** Reads sealed configuration concurrently with Tier-2 policy operations; must never observe a torn config/seal window or accept a tampered/permissive seal file.
- **CI Runners (`ubuntu-24.04`, `windows-latest`, `macos-15`):** Automated verification across Linux, Windows, and macOS on PRs, `main` pushes, and release tags.

## 4. Core Invariants & Hard Bounds

1. **Policy Seal Read & Directory Integrity:** On Unix, opening a policy seal file MUST avoid following symlinks, verify the opened descriptor is a regular file matching the pre-open device/inode, enforce owner-only file permissions (`mode & 0o077 == 0`), and reject any symlink or group/world-writable (`mode & 0o022 != 0`) parent policy directory. Existing `16,384 B` (`16 KiB`) policy seal size cap and `65,536 B` (`64 KiB`) config size cap remain unchanged.
2. **Atomic Lock-Held Policy Operations:** `allowlist add|remove`, `init` auto-seal, and `policy seal` MUST hold an exclusive `.arlog/lock` across reading/updating `.arlog/config.json` and writing the policy seal; `policy status` MUST hold a shared `.arlog/lock` across reading `.arlog/config.json` and verifying the seal. Existing `5,000 ms` lock wait timeout applies.
3. **Transactional Allowlist Auto-Seal:** If an `allowlist add|remove` operation updates `.arlog/config.json` and a mandatory auto-seal fails (`ARLOG_POLICY_DIR` set or pre-existing seal present), the handler MUST atomically restore the previous `.arlog/config.json` bytes before releasing `.arlog/lock`.
4. **Passphrase Input Bounds & Security:** Every passphrase source read from `--*-file` or `--*-stdin` MUST enforce a strict `4,096 B` (`4 KiB`) maximum read size, strip at most one trailing `\r\n` or `\n`, reject empty results after stripping, and zeroize secret buffers on drop. On Unix, `--*-file` MUST reject symlinks (no-follow + device/inode check) and reject group/other permission bits (`mode & 0o077 != 0`, allowing `0400` and `0600`).
5. **Passphrase Precedence & Mutual Exclusion:** For each role (`passphrase`, `wrap_passphrase`, `lock_passphrase`), CLI flags for that role (argv, `--*-file`, `--*-stdin`) are mutually exclusive; when none of that role's CLI flags are supplied, the corresponding environment variable (`ARLOG_PASSPHRASE`, `ARLOG_WRAP_PASSPHRASE`, `ARLOG_LOCK_PASSPHRASE`) is consulted (empty env var is treated as unset). At most one flag per command invocation may consume standard input.
6. **Embedded Size Caps & Architectural Boundaries:** `skills/arlog-ops/SKILL.md <= 8,192 B`, `skills/arlog-ops/references/cli.md <= 16,384 B`, MCP `initialize.instructions <= 2,048 B`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, hexagonal purity in `src/core/`, and `v1.0–v2.x` ledger compatibility all hold.
7. **Human-Owned File Scope:** Edits to `docs/BLUEPRINT.md` and `AGENTS.md` are explicitly authorized for Slice 39 only (folding Slices 37–38 into `docs/BLUEPRINT.md`, pruning `37-v2-3-2-windows-node-hardening.md` brief/spec, and updating `v1.x` wording in `AGENTS.md` to `v2.x`).

## 5. Failure & Edge-Case Policy

- **Permissive seal file or writable parent directory on Unix:** `verify_workspace_policy_seal` fails closed with `InvalidSeal` (exit `3` on `policy status`, locked-down fallback on MCP) until repaired via `arlog policy seal` or permission fix.
- **Symlink swap / concurrent inode change on seal or passphrase file:** Fails closed immediately with `InvalidSeal` (for seal reads) or invalid-input error (for passphrase files) without reading target contents.
- **Mandatory auto-seal failure + rollback failure:** Primary seal error is returned; if restoring prior `config.json` also fails, surface an explicit error indicating both failures without panicking.
- **Optional auto-seal failure (unsealed workspace, no `ARLOG_POLICY_DIR`, read-only home):** Preserves existing warning-on-stderr behavior without rolling back `allowlist` or `init`.
- **Two flags requesting stdin in one command (e.g., `--passphrase-stdin` + `--wrap-passphrase-stdin`):** Rejected at CLI validation (exit `2`) before reading stdin or touching the keystore.
- **Oversized (`> 4,096 B`), non-UTF-8, or blank/whitespace-only-newline passphrase file or stdin:** Rejected fail-closed with exit `2` (never silently truncated or treated as unencrypted).
- **Windows permission checks:** Non-Unix platforms preserve symlink/regular-file/size checks without failing on POSIX mode bits.
- **CI runner failures:** `fail-fast: false` ensures Ubuntu, Windows, macOS, and MSRV `1.88.0` results all report independently on every PR and `main` push.

## 6. Open Risks / Deferred Decisions

- **Deferred:** Unifying Unix no-follow helpers onto a single shared module (Slice 45); Windows release packaging and `arlog update` (Slice 43); interactive TTY hidden-echo prompts (DEFERRED — file/env/stdin covers both interactive pipes and CI/scripted automation without adding TTY crates).
- **Residual risk:** Legacy argv passphrase flags remain callable for backward compatibility and still expose secrets in host process tables if an operator chooses them over env/file/stdin.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| Non-argv passphrase input surface | Support env var, `--*-file`, and `--*-stdin` across all three passphrase roles while keeping argv flags silently compatible | Env + file only (no stdin); emit stderr deprecation warnings on argv flags; remove argv flags | Slightly larger CLI flag surface and mutual-exclusion matrix; operators still using argv flags get no runtime warning |
| Policy seal Unix permission enforcement | Require `mode & 0o077 == 0` on seal file and `mode & 0o022 == 0` (non-symlink) on parent `policies` dir | Reject `mode & 0o022 != 0` only on seal file; require `0700` strictly on parent dir | Manually copied `0644` seal files fail closed as `InvalidSeal` until re-sealed or `chmod 0600` |
| Allowlist mandatory auto-seal failure handling | Hold exclusive `.arlog/lock` and roll back `.arlog/config.json` if mandatory auto-seal fails | Leave updated `config.json` on disk and return error without rollback | Slightly higher lock hold time during seal I/O and extra rollback path complexity |
| Multi-OS CI & MSRV job layout | Run `fmt` + `msrv` (`1.88.0` `cargo check`) on Ubuntu; run `clippy` + locked `test` on Ubuntu, Windows, and macOS | Run all checks on every OS without MSRV; run full test suite on MSRV across all OSes | MSRV verifies compilation only (`cargo check`), not runtime test execution on `1.88.0` |
| Repository license & `v2.3.3` release bump | Add single root MIT `LICENSE`, `Cargo.toml` metadata, and bump to `2.3.3` + `CHANGELOG.md` in Slice 39 | Dual `MIT OR Apache-2.0`; defer `2.3.3` bump to a separate commit | Single MIT license instead of Apache-2.0 patent-grant dual licensing |
