# Requirements Brief — arlog v2.2.0: Configurable Proof Environment Scrubbing & Required Suite Completion Gate

- **Status:** FROZEN
- **Release Target:** `v2.2.0` (Slices 30–31)
- **Source Blueprint:** `docs/BLUEPRINTv2.2.md`

## 1. Problem & Success Criteria

`arlog` currently scrubs child proof environments using a fixed hardcoded allowlist with no per-workspace override, no recorded environment provenance, and no defense-in-depth deny floor for escape-hatch execution; separately, task completion accepts any single non-stale green proof, allowing AI agents to cherry-pick lightweight commands or submit partial fail-fast suite runs. In `v2.2.0`, operators configure proof environment scrubbing (`proof_env`) and an optional mandatory completion suite (`required_completion_suite`) in machine-local `.arlog/config.json`, while proof events record scrubbing provenance and canonical command identity without breaking `v1.0–v2.1` hash chains. Success is observed when: (1) child proof processes and toolchain probes deterministically obey the resolved environment policy with zero secret values leaked into ledger events, (2) task completions missing any step of the configured required suite are rejected with `REQUIRED_SUITE_INCOMPLETE` unless waived by a Tier-2 human decision, and (3) agents see active completion requirements up front in handoff state and auditors see advisory risk flags for `inherit` proofs or missing required-suite coverage across machines and legacy ledgers.

## 2. Explicit Non-Goals

- Adding any new third-party dependencies or changing the synchronous, offline-only `arlog mcp` boundary.
- Syncing `.arlog/config.json`, `proof_env`, or `required_completion_suite` across machines, or modifying the `v2.0`/`v2.1` bundle, Git-ref, or relay sync protocols.
- Adding new CLI subcommands for editing `proof_env` or `required_completion_suite` (operators edit `.arlog/config.json` directly or initialize via `arlog init --preset`).
- Local relay/sync config ergonomics (`default_relay`, `disable_git_sync`) from `docs/HANDOFF.md` (deferred to a later release).
- Per-task or per-branch completion suite overrides (docs-only or exception slices use existing Tier-2 human proof waivers).
- Built-in secret value redaction replacement (existing output redaction remains active as defense-in-depth).

## 3. Actors & Trust Model

- **Human Operator (`HumanCli`, Tier-2, Trusted):** Owns machine-local `.arlog/config.json`, runs `arlog init --preset`, runs `arlog prove`, and issues Tier-2 proof waivers (`arlog decide --waive-proof`) that supersede `required_completion_suite`.
- **AI Agent (`AgentRecorded`, Tier-1, Untrusted for Governance):** Reads handoff state, runs allowlisted proofs/suites, and submits `COMPLETED` state transitions via MCP; cannot alter config, bypass Hard Deny rules, or override `required_completion_suite`.
- **Child Proof Process & Toolchain Probe (Untrusted Execution Boundary):** Spawned directly without a shell under the resolved environment policy; assumed capable of printing any inherited environment variable to stdout/stderr.
- **Read-Only Auditor (`arlog mcp --read-only`):** Inspects audit digests and proof details (including `env_passed_keys` names only) without mutating state.
- **Concurrency:** Proof execution and toolchain probing remain strictly outside the workspace exclusive lock; completion gate checks execute inside the existing exclusive write transaction.

## 4. Core Invariants & Hard Bounds

1. **Zero Secret Values in Ledger:** Environment variable *values* must never be persisted to events, snapshots, audit digests, proof details, or error messages.
2. **Non-Bypassable Hard Deny Floor:** Linker hijack, shell startup hijack, and `arlog` secret variables (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `DYLD_INSERT_LIBRARIES`, `DYLD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `CDPATH`, `ARLOG_PASSPHRASE`) are always stripped in both `scrub` and `inherit` modes and are rejected on config load if placed in `passthrough`.
3. **Backward-Compatible Safe Baseline:** Default mode is `scrub`. The built-in Safe Baseline preserves all 22 existing allowlisted variables (`PATH`, `HOME`, `USER`, `LOGNAME`, `TMPDIR`, `TEMP`, `TMP`, `TERM`, `LANG`, `LC_ALL`, `TZ`, `NO_COLOR`, `CI`, `CARGO_HOME`, `RUSTUP_HOME`, `GOPATH`, `GOMODCACHE`, `VIRTUAL_ENV`, `NODE_PATH`, `XDG_CACHE_HOME`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`) plus `LC_CTYPE`, `SSL_CERT_FILE`, and `SSL_CERT_DIR`. Ecosystem presets (`rust`, `go`, `node`, `python`) append stack-specific cache/toolchain extras to `passthrough` and set `required_completion_suite` to `"default"`.
4. **Toolchain Probe Alignment:** Environment fingerprinting runs under the same resolved `proof_env` policy as the proof runner (retaining locale normalization for deterministic version parsing) so probed and executed toolchains match.
5. **Additive Hash-Chain Compatibility:** All new proof provenance and canonical command-identity fields are strictly additive and omitted when absent, guaranteeing 100% deterministic verification and replay of `v1.0–v2.1` ledgers.
6. **Replay Purity:** `required_completion_suite` is enforced strictly at write time and never fails `arlog verify` or `arlog replay`; active completion requirements shown in `arlog_get_state` are projected from local config at query time and never stored in materialized ledger state.
7. **Canonical Order-Independent Suite Coverage:** When `required_completion_suite` is configured and no valid Tier-2 human waiver is cited, `COMPLETED` requires every distinct step in that suite to be covered by at least one valid, non-stale `GREEN` proof in the submitted evidence (post-last-failed proof, matching the current workspace state binding—clean or dirty), regardless of execution order or whether steps ran via `arlog_run_proof_suite` or individual proof runs.
8. **Hard Bounds:**
   - `proof_env.passthrough`: max **64** entries; exact ASCII env variable names only (`1..=128` bytes, no `=`, no whitespace/NUL/control chars, no wildcards, no Hard Deny keys).
   - `proof_env.extra_deny`: max **64** entries; `1..=128` bytes each; exact names or single leading/trailing `*` wildcard with at least **2** literal characters (bare `*` and multi-wildcard patterns rejected; case-sensitive on Unix, case-insensitive on Windows).
   - Persisted `env_passed_keys` on `Proof` events: recorded only in `scrub` mode, sorted and deduplicated, capped at **128** keys and **2,048 bytes** total; omitted in `inherit` mode (which records `env_scrubbed: false` only).
   - Missing-step error payload on `REQUIRED_SUITE_INCOMPLETE`: bounded to at most the configured suite ceiling (**16** steps).
   - Embedded skill & handoff caps unchanged: `SKILL.md <= 8 KiB`, `references/cli.md <= 16 KiB`, MCP instructions `<= 2 KiB`, task handoff default `<= 2 KiB` (`512..=8,192` bytes).

## 5. Failure & Edge-Case Policy

- **Invalid `proof_env` config** (bad key syntax, count > 64, wildcard in `passthrough`, Hard Deny key in `passthrough`, malformed `extra_deny` pattern): Fail fast on config load (exit code 2 / config validation error). Putting a Hard Deny key in `extra_deny` is redundant and accepted.
- **Invalid `required_completion_suite` config** (references nonexistent suite, empty suite, or a suite containing any step denied by `allowlist`): Fail fast on config load (exit code 2 / config validation error).
- **Proof fails (`RED`) while `scrub` is active:** Record normal `RED` proof with `env_scrubbed: true` and `env_passed_keys`, and include a concise hint pointing to `.arlog/config.json` `proof_env.passthrough`.
- **Completion missing one or more required suite steps** (including single-proof submission when suite has >= 2 steps, or fail-fast partial suite submission): Reject write atomically with domain error `REQUIRED_SUITE_INCOMPLETE` naming `required_suite`, `missing_steps`, and remediation (`arlog_run_proof_suite` or Tier-2 waiver).
- **Single-step required suite (e.g., `node` / `python` starter presets):** Accept either single `proof` or `proof_set` evidence when the cited proof matches the sole required step.
- **Legacy `v1.0–v2.1` proofs lacking canonical command identity:** Fail closed at write time under `required_completion_suite` (requiring a fresh `v2.2.0+` run); never break replay/verify; surface advisory risk flag `MISSING_REQUIRED_SUITE_PROOF` in `arlog_get_audit_digest`.
- **Cross-machine completion missing local required suite or `inherit`-mode proof:** Replay/verify succeed; `arlog_get_audit_digest` emits advisory risk flags (`MISSING_REQUIRED_SUITE_PROOF` and an un-scrubbed env warning flag).
- **Tier-2 Human Proof Waiver:** Takes highest precedence and bypasses `required_completion_suite` when valid, task-scoped, and unsuperseded.

## 6. Open Risks / Deferred Decisions

- **DEFERRED (v2.2.x / v2.3):** Local `.arlog/config.json` relay ergonomics (`default_relay`, `disable_git_sync`).
- **DEFERRED:** CLI subcommands to mutate `proof_env` or `required_completion_suite` (currently manual JSON edit or `arlog init --preset`).
- **DEFERRED:** Per-step working directory (`cwd`) in proof suites (all proofs remain rooted at workspace root).
- **Open Risk:** Legacy repos upgrading with `mode: "inherit"` still cannot pass `LD_LIBRARY_PATH`; documented as an intentional security floor.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **v2.2.0 Release Scope** | Strictly Proof Env Policy + Required Suite Gate (2 slices) | Bundling `default_relay` / `disable_git_sync` toggles into `v2.2.0` | Relay config ergonomics wait for a subsequent release |
| **Safe Baseline Size** | Retain all 22 existing allowlisted vars + 3 POSIX defaults; presets add extras | Shrink built-in baseline to strict POSIX-only vars | Built-in baseline stays slightly wider (7 ecosystem path vars) unless pruned via `extra_deny` |
| **Workspace Cleanliness Under Suite Gate** | Reuse existing workspace-state binding (clean or dirty, must match across all steps) | Mandate clean working tree (`tree_dirty == false`) for suite completions | Pre-commit completions remain allowed (relying on audit digest `PROOF_DIRTY_TREE` visibility) |
| **`inherit` Mode Floor & Provenance** | Always enforce Hard Deny + `extra_deny`; omit `env_passed_keys` in `inherit` mode | Unfiltered host env pass-through and/or recording full host env key list | Exotic toolchains needing `LD_LIBRARY_PATH` remain blocked; `inherit` proofs omit per-key diagnostics |
| **Legacy Proof Matching at Write Time** | Fail closed when canonical command identity is absent | Best-effort matching against truncated 256-byte display strings | Mid-flight tasks upgraded from `v2.1` must re-run proofs once after enabling `required_completion_suite` |
| **`extra_deny` Pattern Syntax** | Exact names + single leading/trailing `*` wildcard (>= 2 literal chars) | Exact names only; or full regular expressions | Minor extra validation surface vs. exact-only, and cannot express mid-string/complex patterns |
| **Preset Suite Name** | `init --preset` sets `required_completion_suite` to `"default"` | Renaming preset suites to `"ci"` | Diverges from `BLUEPRINTv2.2.md`'s `"ci"` example while staying consistent with existing `v1.2–v2.1` presets |
