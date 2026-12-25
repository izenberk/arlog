# Requirements Brief 42 — `v2.4.0` Policy/Suite CLI, Presets, Signals & Dogfood Follow-Ups

- **Status:** FROZEN
- **Release Target:** `v2.4.0` (Phase 2 Slice 42; crate version remains `2.3.3` until Phase 2 completes in Slice 43; zero new MCP tools; permits at most 1 vetted, zero-async OS signal-handling dependency to be locked in Spec 42)
- **Origin:** `ADR-0010` Phase 2 (Slice 42), `docs/ROADMAP.md`, and the 6 Engineering Pillars in `docs/BLUEPRINT.md`

## 1. Problem & Success Criteria

Workspace policy and proof-suite configuration currently require hand-editing `.arlog/config.json` followed by `arlog policy seal`; `init --preset` lacks narrow presets for modern Node (`pnpm`/`yarn`/`bun`) and Python (`uv`/`mypy`) ecosystems; long-running CLI processes (`serve`, `sync watch`, `tail --follow`) do not catch `SIGINT`/`SIGTERM` for graceful drain and secret-zeroizing drop execution; and real-world dogfooding exposed three verification ergonomics gaps: opaque `digest_truncated` warnings, redundant full-suite reruns across tasks on the same clean Git commit, and `CRITICAL` audit alarms on human-approved non-code (docs/spec/planning) tasks.

**Success Criteria:**
1. **Tier-2 `arlog suite` & `arlog policy` CLI:** Operators can inspect and mutate proof suites (`suite list`, `suite show <name>`, `suite add <name>`, `suite remove <name>`) and core workspace policy fields (`policy show`, `policy set`, and typed list editors for `proof-env`, `denied-args`, and `watched-paths`, alongside existing `policy seal` and `policy status`) without manual JSON editing. Every mutating command executes under the exclusive workspace lock, validates the resulting configuration, rejects mutations if an existing policy seal is tampered/invalid, and atomically re-seals `.arlog/config.json`.
2. **Expanded `init --preset`:** `arlog init --preset` supports 8 narrow presets: existing `rust`, `node`, `go`, `python` (preserving backward-compatible `default` suites while adding `mypy` to `python`'s allowlist) plus dedicated `pnpm`, `yarn`, `bun`, and `python-uv` presets with least-privilege allowlists, ecosystem env passthroughs, vacuous-test argument denylists, and matching `default` completion suites (`pnpm test`, `yarn test`, `bun test`, `uv run pytest -q`).
3. **Cooperative `SIGINT`/`SIGTERM` Shutdown:** `arlog serve run`, `arlog sync watch`, and `arlog tail --follow` register cooperative OS termination handlers (`SIGINT`/`SIGTERM` on Unix; `Ctrl-C`/`Ctrl-Break` on Windows). The first signal flips the cooperative stop flag, wakes polling loops within `<= 250 ms`, lets in-flight work drain within bounded timeouts, runs all drop/zeroize guards, emits a concise stderr shutdown notice, and exits `0`; a second signal forces immediate termination (`130`/`143`).
4. **Dogfood Ergonomics & Diagnostics:**
   - **Truncation diagnostics:** When working-tree digesting truncates, the proof's Git binding records bounded additive reason tags and up to `16` sanitized sample truncated relative paths (strictly omitted when not truncated), surfaced in `show`, `proof-detail`, `audit`, and stale/cross-task proof error diagnostics.
   - **Opt-in cross-task clean-tree proof reuse:** A workspace policy toggle (default `false`) allows a task's `COMPLETED` transition to cite a passing OS-verified proof (or proof set) recorded under another task on the **same session and branch** when both proof and live workspace are on the same **clean** Git `HEAD` with matching non-truncated digest, respecting `require_local_env_proof`, `required_completion_suite`, and post-failure freshness; `audit` records a `LOW` informational flag.
   - **Verifiable non-code task proof waivers:** Tier-2 human waivers support an explicit `non-code` waiver classification (with ergonomic CLI flag/subcommand). `audit` classifies a valid non-code waiver as `LOW` when all recorded task file diffs are non-code paths, and escalates to `HIGH` if any recorded file diff touches code/build/config paths.
5. **Docs Parity:** `skills/arlog-ops/references/cli.md` documents the new `suite`, `policy`, preset, and non-code waiver commands within `<= 16,384 B`; `SKILL.md` remains within its `<= 5,500 B` slim target (`<= 8,192 B` hard cap).

## 2. Explicit Non-Goals

- Adding CLI editors for rare/advanced config fields (`proof_sandbox`, `custom_redact_patterns`, `log_rotation_bytes`) — those remain editable in `.arlog/config.json` + `arlog policy seal`.
- Allowing Tier-1 agents to self-waive proofs for non-code tasks or mutate suites/policies over MCP (`arlog mcp` stays 100% offline Tier-1 with zero new MCP tools).
- Allowing cross-task proof reuse on dirty working trees, truncated digests, non-Git workspaces, or across different sessions/branches.
- Automatically migrating or mutating existing workspaces' `.arlog/config.json` when presets expand.
- Bumping crate version to `2.4.0` or updating `CHANGELOG.md` for `v2.4.0`, Windows release packaging / `arlog update` (Slice 43), or filestore scaling / portability refactors (Slices 44–45).

## 3. Actors & Trust Model

- **Tier-2 Human Operator (trusted CLI caller):** Configures suites, workspace policies, presets, and non-code proof waivers via CLI; stops long-running daemons/watchers cleanly via OS signals.
- **Tier-1 Agent (offline MCP caller, untrusted inputs):** May cite cross-task clean-tree proofs only when Tier-2 policy explicitly enables reuse and all freshness/suite checks pass; may never self-waive, edit policy/suites, or bypass seals.
- **Untrusted Ledger & Workspace Inputs:** Truncated relative paths, suite step arguments, waiver reasons, and file-diff paths are untrusted strings; all display/error surfaces sanitize control/BiDi/ANSI sequences before terminal output and preserve `UNTRUSTED_DATA_NOT_INSTRUCTIONS` labeling in JSON outputs.
- **Concurrency:** All `suite`/`policy` writes serialize via the exclusive workspace lock (holding the lock across config validation, atomic write, and auto-seal, with rollback on mandatory seal failure). `serve`, `sync watch`, and `tail --follow` signal handlers must be strictly async-signal-safe (atomic flag flip only; no locks, heap allocation, or I/O inside signal context).

## 4. Core Invariants & Hard Bounds

1. **Atomic Lock + Seal Continuity:** Every `suite` and `policy` mutation MUST verify that the pre-mutation policy seal is not `MISMATCH`/`INVALID` (failing closed with exit `3`), validate the mutated config before persisting, write atomically, and re-seal under the same exclusive lock.
2. **Suite Integrity Invariant:** `suite add` MUST reject steps not permitted by the current allowlist or matching `denied_arg_patterns`. `suite remove <name>` MUST fail closed if `<name>` is the active `required_completion_suite` unless `--clear-required` is explicitly passed.
3. **Zero Self-Waiver Boundary:** Non-code waivers remain strictly Tier-2 human-recorded decisions; Tier-1 agents can only request human approval and cite a valid, unrevoked Tier-2 waiver.
4. **BLAKE3 & Schema Compatibility:** All new config fields (`allow_cross_task_proof_reuse`) and event metadata fields (truncation diagnostics, waiver kind) MUST be strictly optional/additive (`skip_serializing_if` when default/empty) so `v1.0–v2.x` ledgers and existing configs validate and verify identically.
5. **Hard Numeric Bounds:**
   - Suites: `<= 32` suites, `<= 16` steps/suite, `<= 64` args/step, `<= 256 B`/arg, `<= 4,096 B` total argv per suite, step timeout `1..=3,600 s`.
   - Policy fields: `proof_env.passthrough <= 64` entries (`<= 128 B`), `proof_env.extra_deny <= 64` entries (`<= 128 B`), `denied_arg_patterns <= 64` (`<= 128 B`), `extra_watched_paths <= 64` (`<= 256 B`), `green_output_max_bytes` `1,024..=65,536 B`, `lock_timeout_secs` `1..=60 s`, `config.json <= 1 MiB`.
   - Cooperative shutdown: polling wakeup latency `<= 250 ms` (`tail --follow`, `sync watch`); relay server connection drain timeout `<= 2 s`; sync watcher finishes at most one in-flight sync cycle (bounded by request timeout `1..=60 s`); second termination signal exits immediately (`130`/`143`).
   - Truncation diagnostics: up to `16` sample truncated relative paths (each `<= 256 B`, sanitized) and up to `6` distinct reason tags (`file_count`, `file_size`, `total_bytes`, `submodules`, `symlinks`, `extra_watched_paths`).
   - Non-code waiver path allowlist (built-in deterministic set): `docs/**`, `*.md`, `*.txt`, `*.rst`, `*.adoc`, `*.svg`, `*.png`, `LICENSE*`, `CHANGELOG*`, `.arlog/**`.
   - Embedded docs caps: `SKILL.md <= 8,192 B` (slim target `<= 5,500 B`), `references/cli.md <= 16,384 B`, MCP `initialize.instructions <= 2,048 B`.
6. **Architectural Guardrails:** Hexagonal purity in `src/core/`, `#![forbid(unsafe_code)]`, `panic = "unwind"`, zero async runtime, offline stdio MCP, and at most `1` vetted zero-async signal-handling dependency explicitly locked in Spec 42.

## 5. Failure & Edge-Case Policy

- **Tampered or invalid policy seal before `suite`/`policy` mutation:** Fail closed with exit `3` (`CONFIG_SEAL_MISMATCH`) without modifying `.arlog/config.json`.
- **Mandatory auto-seal failure after writing config:** Restore previous `.arlog/config.json` bytes under the held exclusive lock before returning an error (preserving Slice 39 rollback semantics).
- **Invalid `suite` or `policy` arguments (disallowed step, denied arg pattern, removing active required suite without `--clear-required`, out-of-range numeric knob, invalid timezone, hard-denied env key in passthrough, missing suite/entry):** Fail closed with exit `2` (`InvalidInput`) and leave config untouched.
- **Cross-task proof reuse when disabled, dirty, truncated, non-Git, different branch/session, or predating a failed proof on the completing task:** Fail closed with structured remediation indicating why reuse was rejected (including truncated paths if `digest_truncated` caused rejection).
- **Non-code waiver cited on a task with code/build/config `file_diff` entries:** Completion remains permitted (honoring Tier-2 human authority), but `arlog audit` escalates the finding from `LOW` to `HIGH` so misclassified waivers fail `--fail-on high`.
- **Signal handler registration failure at startup (`serve`, `sync watch`, `tail --follow`):** Fail closed before entering the long-running loop rather than silently running without termination handling.
- **Broken pipe on stdout (`suite list`, `policy show`, `tail --follow`):** Exit cleanly with exit `0`.

## 6. Open Risks / Deferred Decisions

- **CLI editors for `proof_sandbox`, `custom_redact_patterns`, and `log_rotation_bytes` (DEFERRED):** Rare advanced fields stay editable in `.arlog/config.json` + `arlog policy seal`; can be added later if operator demand arises.
- **Configurable custom non-code path globs (DEFERRED):** Built-in deterministic non-code path set avoids config surface bloat; user-configurable path patterns can be evaluated post-`v2.4.0`.
- **Windows Job Object child-tree cleanup for verifier subprocesses (DEFERRED to Slice 45):** Cooperative CLI signal handling in Slice 42 covers long-running `serve`/`sync watch`/`tail --follow` processes, while verifier child-tree Job Object unification remains scheduled for Slice 45.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| Cross-task proof reuse policy | Opt-in workspace toggle (default `false`), clean Git `HEAD` + matching non-truncated digest, same session/branch, `LOW` audit note | Default-on reuse across dirty worktrees; unconditional ban on reuse | Workspaces must explicitly opt in, and multi-task dirty worktrees still require per-task proofs |
| Non-code task proof waivers | Tier-2 human-issued `non-code` waiver; `LOW` in `audit` when diffs are non-code, escalated to `HIGH` if code/config diffs exist | Tier-1 self-waiver by path globs; unconditional `LOW` ignoring recorded diffs | Pure docs/spec tasks still require one Tier-2 human waiver command, and uncommon non-code file types outside the built-in list trigger `HIGH` |
| `suite` & `policy` CLI surface | Dedicated `arlog suite` CRUD + `arlog policy show/set` and typed list editors for core knobs, omitting 3 rare advanced fields | Generic key-value setter for all 16 fields; manual JSON editing only | Editing `proof_sandbox`, `custom_redact_patterns`, or `log_rotation_bytes` still requires editing `config.json` + `policy seal` |
| `init --preset` expansion | Keep 4 existing presets compatible (`mypy` added to `python`) and add 4 dedicated presets (`pnpm`, `yarn`, `bun`, `python-uv`) | Widen `node`/`python` allowlists while keeping 4 presets only | 8 preset names to discover instead of 4 |
| Cooperative `SIGINT`/`SIGTERM` shutdown | Approve 1 vetted zero-async signal dependency; graceful drain + `exit 0` on first signal, immediate `130`/`143` on second | Defer signal handling to keep zero new crates; always exit `130`/`143` on graceful stop | Adds one small dependency to `Cargo.toml` and departs from raw POSIX `130`/`143` exit code on graceful first-signal shutdown |
| `digest_truncated` path diagnostics | Bounded additive reason tags + up to 16 sanitized sample paths persisted on truncated proof Git bindings (omitted when clean) | Ephemeral stderr-only logging without ledger persistence | Adds up to ~4.5 KiB of optional metadata on truncated proof events only |
| Suite validation & removal safety | Validate steps against allowlist & `denied_arg_patterns` on `suite add`; require `--clear-required` to remove active required suite | Allow defining unrunnable suites; silently clear `required_completion_suite` on remove | Operators must add allowlist rules before adding a suite step and pass an extra flag to remove an active required suite |
