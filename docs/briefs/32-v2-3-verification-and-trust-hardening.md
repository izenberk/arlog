# Requirements Brief — `v2.3` Security & Verification Hardening

**Status:** FROZEN
**Target Release:** `v2.3.0` (Slices 32–35)
**Governing Pillars:** Robustness, Efficiency, Distributed, Observability, Portability, Privacy/Safety (`docs/BLUEPRINT.md` §2)

## 1. Problem & Success Criteria

`v2.2.0` introduced proof environment scrubbing and required-suite completion gating, but a post-release verification audit surfaced seven trust-boundary and proof-integrity gaps: workspace-writable policy tampering, vacuous exit-0 proofs and test tampering, stale-proof digest blind spots, pre-lock TOCTOU and post-completion workspace drift, per-task blocking gate evasion and stale toolchain fingerprints, unhardened git/proof subprocess invocation, and prompt-injection exposure when untrusted ledger text is read back into LLM context.

`v2.3.0` succeeds when:
1. A Tier-1 agent with workspace write access cannot silently weaken local verification policy (`.arlog/config.json`) without tripping a fail-closed Tier-2 policy seal check.
2. Deterministic proof-bypass shortcuts (ad-hoc proof execution when suite-only mode is enabled, or zero-test runner flags) are rejected at write time, while heuristic test-tampering and zero-test signals surface deterministically in read-only audits.
3. Stale-proof freshness covers submodules, in-workspace symlinks, and configured ignored paths, captures git state inside the exclusive write lock, and surfaces unexplained post-completion working-tree drift.
4. Blocking human gates freeze task completion across the branch and cannot be evaded via Tier-1 cancellation, while toolchain fingerprints refresh on proof execution and local-env completion checks.
5. Read-only git probes disable repository-controlled code execution hooks, proof child process trees are cleaned up tightly, optional Tier-2 sandbox wrappers fail closed, and untrusted ledger fields are sanitized, structurally framed, and explicitly marked as untrusted data across skill and MCP instructions.

## 2. Explicit Non-Goals

- **OS kernel sandboxing inside `arlog`:** No Linux Landlock, mount/PID namespaces, seccomp, or AppArmor integration in `v2.3`; same-UID filesystem isolation (e.g., hiding `~/.arlog/keystore/` from a same-UID proof child without an external sandbox wrapper or encrypted keystore) is explicitly out of scope to preserve `#![forbid(unsafe_code)]`, zero new crates, and cross-platform portability.
- **Remote or synced policy:** Machine-local configuration and out-of-workspace Tier-2 policy seals are never exported, synced via Git/relay, or overwritten by peer snapshots.
- **Replay/verify dependency on live config or working tree:** Ledger verification and state replay remain 100% deterministic from immutable event logs alone.
- **Unrelated roadmap items:** Read-only historical session inspection (`arlog session list` / `--session`), relay CLI defaults (`default_relay` / `disable_git_sync`), and human-owned edits to `AGENTS.md` are excluded from `v2.3`.

## 3. Actors & Trust Model

- **Tier-2 Human Operator (Trusted, local terminal CLI):** Owns machine-local policy, Tier-2 policy seals under `~/.arlog/`, approvals, waivers, and optional external sandbox wrappers.
- **Tier-1 AI Agent (Untrusted / semi-trusted, offline MCP stdio):** Has read/write access to workspace files (including `.arlog/config.json`), may attempt shortcutting or prompt-driven misuse, and must never forge Tier-2 authority or weaken sealed policy.
- **Workspace Git Config & Proof Subprocesses (Untrusted):** Hostile `.git/config` hooks/monitors and runaway child processes must not execute arbitrary commands during read-only probes or survive proof timeouts.
- **Ledger Payloads & Synced Peer Text (Untrusted Data):** Rationales, notes, task/diff summaries, proof stdout/stderr snippets, and synced peer fields read back into LLM context must be treated strictly as untrusted data, never executable instructions or authority overrides.
- **Concurrency:** Single-host multi-process access coordinated via transactional exclusive file locks on `.arlog/lock`; single active mutating task claim per branch.

## 4. Core Invariants & Hard Bounds

1. **Zero new dependencies & zero `unsafe`:** Maintain existing crate set, `#![forbid(unsafe_code)]`, `panic = "unwind"`, hexagonal purity in `src/core/`, and 100% offline MCP server.
2. **Additive BLAKE3 backward compatibility:** All new event, state, and projection fields must be strictly additive so existing `v1.0–v2.2` ledgers verify and replay identically.
3. **Out-of-workspace policy authority:** Policy seals live strictly outside the repository under the user's home arlog directory, bound to the workspace, plain-text JSON, created/updated exclusively by Tier-2 CLI actions.
4. **Branch-level blocking gate freeze:** Any unresolved `blocking: true` human gate prevents all `COMPLETED` transitions on that branch and forbids Tier-1 `CANCELLED` transitions on the gated task.
5. **Lock-held freshness capture:** Workspace git state for proof and completion writes is captured inside the exclusive `.arlog/lock` critical section.
6. **Hard numeric bounds:**
   - `extra_watched_paths`: max `64` relative workspace paths, max `256` bytes per path (no absolute paths or parent `..` traversal), max `1 MiB` per watched file, max `16 MiB` total watched bytes hashed per digest.
   - Symlink resolution: max dereference depth `4`; strictly confined to the canonical workspace root.
   - Submodule status probes: max `64` submodules per digest.
   - Denied proof argument patterns: max `64` patterns per policy, max `128` bytes per pattern.
   - Optional external sandbox wrapper: `1` executable plus max `16` fixed arguments, max `256` bytes per argument.
   - Embedded skill & MCP caps (unchanged): `SKILL.md <= 5.5 KiB` target (`<= 8 KiB` hard cap), `references/cli.md <= 16 KiB`, MCP `initialize.instructions <= 2 KiB`.

## 5. Failure & Edge-Case Policy

- **Policy seal mismatch (`CONFIG_SEAL_MISMATCH`):** Fail closed on all Tier-1 mutations and proof executions at startup and on mid-session reload; keep read-only inspection and audit tools available while surfacing a high-severity audit alert so a human or read-only auditor can inspect the tamper.
- **Legacy unsealed workspace (`UNSEALED_CONFIG`):** Pre-`v2.3` workspaces without a seal remain operational on upgrade, emit a visible warning and medium-severity `UNSEALED_CONFIG` audit alert, and auto-seal on the next Tier-2 policy command or explicit Tier-2 seal command.
- **External sandbox wrapper fault:** If a sandbox wrapper is configured and the binary is missing, invalid, or fails to spawn, fail closed immediately—never silently fall back to unsandboxed execution.
- **Watched-path edge cases:** Reject absolute paths or `..` traversal fail-fast on config load; hash a deterministic absent marker when a configured path does not currently exist (so creating it later invalidates prior proofs); mark the workspace digest truncated (fail-closed) if any watched file exceeds `1 MiB` or total exceeds `16 MiB`.
- **Symlink & submodule edge cases:** For symlinks resolving inside the canonical workspace root (within depth `4`), hash both link path and target contents; for external, dangling, or cyclic symlinks, hash only the raw link target string without reading outside the workspace and emit an `EXTERNAL_SYMLINK_IN_TREE` audit warning. If submodule count exceeds `64`, mark the digest truncated.
- **Non-git workspace (`NotAGitRepo`):** Emit `NON_GIT_UNBOUND_PROOF` in audits by default; fail closed on completion if optional `require_git_binding` policy toggle is enabled.
- **Post-completion drift (`POST_COMPLETION_DRIFT`):** Flag in read-only audits only when live working-tree state diverges from the latest `COMPLETED` task and no newer `IN_PROGRESS` task or superseding commit accounts for the edits.
- **Abandoned failed task (`ABANDONED_FAILED_TASK`):** Allow Tier-1 cancellation of a non-gated task with an unresolved `RED` proof (preserving legitimate pivots), while emitting a persistent audit flag.

## 6. Open Risks / Deferred Decisions

- **Same-UID OS kernel confinement:** Deferred beyond `v2.3`; users requiring strict kernel-level filesystem isolation for proof subprocesses must configure an external sandbox wrapper (e.g., `bwrap`) or encrypt device keys with a passphrase (already protected by `ARLOG_PASSPHRASE` hard-deny).
- **Heuristic false positives/negatives in test tampering:** Zero-test output parsing and test-file edit checks are inherently runner-dependent and therefore deliberately kept advisory in `arlog_get_audit_digest` rather than write-time blockers.
- **Session-escape (`setsid`) by hostile proof children:** Standard POSIX process-group killing cannot reach processes that detach into a new session without OS cgroup/namespace confinement; mitigated by documentation and optional external sandbox wrappers.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| Config tamper protection | Out-of-workspace plain-text Tier-2 policy seal under `~/.arlog/` | Startup-frozen config only; workspace-only config | Manual editor edits to `.arlog/config.json` require a Tier-2 CLI re-seal step |
| Legacy upgrade seal mode | Auto-seal on new `init`/Tier-2 writes + `UNSEALED_CONFIG` warning on legacy repos | Immediate hard-break of all existing `v2.2` repos | Existing workspaces remain unsealed until the operator runs a Tier-2 seal/policy command |
| Proof subprocess isolation | Hardened git probes + process-tree cleanup + optional external sandbox wrapper | Linux-only Landlock/namespace crate or `unsafe` syscalls | No built-in kernel confinement against same-UID proof processes without an external wrapper |
| Vacuous `GREEN` & test tampering | Write-time reject for `suite_only` & denied flags; audit flags for 0-test/test edits | Write-time hard-blocking on heuristic output/diff parsing | Subtle test gutting is caught at audit time rather than blocked synchronously |
| Blocking gate evasion | Branch-wide `COMPLETED` freeze + forbid Tier-1 cancel of gated task; audit abandoned `RED` | Task-only blocking gates; forbid all Tier-1 task cancellations | Parallel unrelated task completion on the same branch requires `blocking: false` or another branch |
| Symlink & non-git handling | In-workspace target hashing + external link audit flag; advisory non-git flag + opt-in strict toggle | Reading arbitrary external symlink targets; hard-breaking non-git repos | External symlink target content changes are flagged rather than hashed |
| Post-completion drift scope | Flag latest `COMPLETED` task only when unexplained by newer active task/commit | Flag every historical `COMPLETED` task against live tree | Mid-session edits under a new `IN_PROGRESS` task do not retroactively re-flag earlier completed tasks |
| `env_fingerprint` refresh | Refresh on proof execution and `require_local_env_proof` checks; keep read queries cached | Process-lifetime cache; re-probe on every read call | Minor subprocess probe overhead during proof/completion writes |
| Prompt-injection defense | Skill + MCP instructions + bidi/control sanitization + structural untrusted-data framing | Instructions only without framing or sanitization | Small per-field token overhead in projected handoff and proof views |
