# Requirements Brief — Slice 36: Remembered Default Sync Remote (v2.3.1)

**Status:** FROZEN  
**Target Release:** `v2.3.1` (QoL / Sync Ergonomics)

## 1. Problem & Success Criteria

Daily multi-machine synchronization against a self-hosted zero-knowledge relay currently requires re-typing the full relay URL on every `arlog sync push`, `pull`, `status`, `watch`, and `machine enroll` invocation. Worse, omitting the relay flag on `sync push`, `pull`, or `status` silently falls back to pushing or reading orphan Git refs on `origin`, creating an easy footgun for accidentally publishing encrypted refs to a public Git host.

This slice is complete when:
1. An operator can set a default sync target (either a relay URL or a Git remote name) once at the machine-global level or per workspace, inspect the active target and its resolution source, and clear either scope cleanly.
2. An operator can also persist a workspace default inline by passing a set-default flag alongside an explicit relay or Git remote during `sync push` or `sync pull` (persisting only after a non-dry-run sync succeeds).
3. Bare `arlog sync push`, `pull`, `status`, `watch`, and `machine enroll` resolve their target through a single deterministic precedence chain without re-typing the relay URL, while explicit CLI flags always override saved defaults and `machine revoke` remains explicitly opt-in for remote relay revocation.
4. No private relay URL or machine-local sync configuration is ever written inside `.arlog/` or tracked repository files, and a corrupt or tampered remote config file never downgrades into a silent Git `origin` push.

## 2. Explicit Non-Goals

- **Named remote aliases** (e.g., Git-style multiple named remotes `add/remove <alias>`) — single default per scope only; extensible later.
- **Combined bidirectional sync command** (one-shot `pull + push`) — keep `push`, `pull`, `status`, and `watch` separate with atomic, unambiguous outcomes.
- **Auto-saving one-off `--relay` or `--remote` flags** without an explicit set-default action.
- **Auto-inheriting the default relay in `arlog machine revoke`** — remote revocation stays explicitly triggered via `--relay`.
- **Automatic replication of sync target config across machines** — remote topology is strictly machine-local.
- **Any network or sync behavior inside `arlog mcp`** — the MCP server remains 100% offline and never reads or invokes sync remotes.
- **New third-party crates** — zero additions to `Cargo.toml` (ADR-0001 / ADR-0009).

## 3. Actors & Trust Model

- **Human / CLI Operator (Tier-2, trusted):** Configures machine-global and per-workspace sync defaults via CLI, inspects active defaults, and runs `sync` / `machine` commands.
- **Workspace-Resident AI Agent (Tier-1, untrusted for sync config):** Has full read/write access to the repository working tree and `.arlog/`, and may attempt to redirect sync pushes or exfiltrate private relay addresses if config lived inside the workspace. Therefore, saved remote configuration MUST live strictly outside the workspace under the user's owner-only machine config root (same Tier-2 trust boundary as the external keystore and `v2.3.0` Tier-2 policy seals).
- **Concurrency:** Multiple CLI processes or a live `sync watch` process may read or update saved remote config concurrently across terminals; file-level locking and atomic replacement are required.

## 4. Core Invariants & Hard Bounds

1. **Out-of-Workspace Isolation & Permissions:** Saved sync remote config lives outside any workspace under the user's machine config directory (honoring the existing config/keystore override conventions for test isolation), with `0700` directory permissions, `0600` regular-file permissions, and strict symlink rejection on both directory and file opens.
2. **Deterministic Target Precedence (for `sync push`, `pull`, `status`):**
   1. Explicit CLI flag (`--relay` or `--remote`, mutually exclusive)
   2. `ARLOG_RELAY` environment variable (only when neither `--relay` nor `--remote` is supplied)
   3. Per-workspace saved default (bound to canonical workspace root so it works even before initial enrollment or first pull)
   4. Machine-global saved default
   5. Legacy fallback to Git remote `origin`, **unless** `disable_git_fallback` is enabled at the workspace or global level (in which case fail closed).
3. **Relay-Only Precedence (for `sync watch` and `machine enroll`):** Same precedence steps 1–4, except if the winning target is a Git remote or unset, fail closed with an actionable error instructing the user to pass `--relay` or configure a relay default.
4. **Explicit-Only Persistence & Save-After-Success:** One-off `--relay` / `--remote` runs never mutate saved defaults. Inline `-u` / `--set-default` on `sync push` or `sync pull` persists the workspace default **only after** the sync completes successfully and **never** during `--dry-run`.
5. **No Leakage / Redaction:** Saved relay URLs are validated by the existing strict relay URL rules (no embedded userinfo/credentials, allowed schemes and host bounds) and redacted consistently when displayed; nothing is written inside `.arlog/`.
6. **Hard Numeric Bounds:**
   - Maximum saved per-workspace entries: **256** workspaces.
   - Maximum serialized remote config file size: **128 KiB** (`131,072` bytes).
   - Lock acquisition timeout: **5 seconds** (matching existing keystore and ledger locks).
   - Relay URL and Git remote name length/character caps: identical to existing validated domain bounds (`<= 256` bytes relay URL, existing Git remote name cap).
   - Embedded skill & MCP instruction caps remain strictly enforced (`SKILL.md <= 5.5 KiB`, `references/cli.md <= 16 KiB`, MCP instructions `<= 2 KiB`).

## 5. Failure & Edge-Case Policy

- **Corrupt, Unreadable, Symlinked, or Unsafe-Permission Remote Config:** Fail closed immediately with an actionable error. **Never** silently ignore a broken config file and fall back to Git `origin` (prevents corruption from downgrading a relay user into pushing to GitHub).
- **Malformed `ARLOG_RELAY` Environment Variable:** Fail closed immediately with a validation error; never ignore a set-but-invalid `ARLOG_RELAY` (treat empty/whitespace-only `ARLOG_RELAY` as invalid, not silently unset, to avoid silent Git fallback on misconfigured shells).
- **Mutually Exclusive / Invalid Flag Combinations:** Passing both `--relay` and `--remote` fails closed; passing `-u` / `--set-default` without an explicit `--relay` or `--remote` fails closed; passing `-u` / `--set-default` with `--dry-run` on `sync pull` either fails closed or refuses to persist (must never mutate saved config during a dry run — exact CLI error vs. no-op to be locked in `jit-spec`).
- **Mid-Flight Push/Pull Failure with `-u`:** Saved defaults remain completely untouched if authentication, network, signature verification, or local import fails.
- **Unenrolled / Fresh-Clone Workspace:** Per-workspace defaults resolve by canonical workspace path so `sync remote set` and bare `sync pull` work before `.arlog/machines.json` exists.
- **`disable_git_fallback` Enabled + No Target Resolved:** Bare `sync push`, `pull`, or `status` fails closed with guidance to set a default remote or pass `--relay` / `--remote` explicitly; explicit `--remote <name>` still works when intentionally requested.
- **Entry Cap Exceeded (`> 256` Workspaces):** Setting a new workspace entry fails closed with a clear limit error instructing the operator to clear stale workspace entries; updating an existing workspace entry or modifying the global default still succeeds.

## 6. Open Risks / Deferred Decisions

- **Workspace directory moves/renames:** Because per-workspace entries bind to the canonical workspace directory path, moving a repo directory on disk requires re-setting its per-workspace override (the machine-global default still applies automatically).
- **Stale workspace entry pruning:** Automatic garbage collection of deleted workspace paths is `DEFERRED`; explicit clearing of the current workspace or a named entry handles cleanup in this iteration.
- **Remote revocation opt-in shortcut (`machine revoke --use-default-relay`):** `DEFERRED` — keep `machine revoke` strictly requiring explicit `--relay <URL>` for now.
- **Named remote aliases (`sync remote add/remove <name>`):** `DEFERRED` — current single-default schema can evolve additively if multi-relay workflows emerge later.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Remote model** | Single default target per scope (`relay` or `git`) + `-u` + `ARLOG_RELAY` | Full Git-style named remote table + combined `pull+push` command | Users rotating across 2+ relays frequently must pass `--relay` or `ARLOG_RELAY` instead of short aliases. |
| **Config storage boundary** | Out-of-workspace owner-only (`0600`) config with Workspace > Global 2-layer resolution | Storing relay URL inside `.arlog/config.json` (even if Tier-2 sealed) | Per-workspace override does not travel automatically inside a Git clone and must be re-set if the repo directory is moved. |
| **Unconfigured bare `sync` behavior** | Backward-compatible fallback to Git `origin`, plus opt-in `disable_git_fallback` guard | Breaking hard error on all unconfigured bare `sync` commands | On a brand-new machine with neither a global default nor `disable_git_fallback` set, bare `sync push` still targets Git `origin`. |
| **Inline saving semantics** | Explicit-only (`sync remote set` or `-u`/`--set-default`, persisted only after success) | Auto-remembering the last `--relay` URL on every invocation | First-time relay use requires either one `sync remote set` call or adding `-u` once. |
| **`machine revoke` inheritance** | Keep remote revocation explicit (`--relay <URL>` required); inherit on `sync *` and `machine enroll` | Auto-inheriting default relay in `machine revoke` | Remote machine revocation requires explicitly passing the relay URL. |
| **Corrupt config / bad `ARLOG_RELAY`** | Fail closed immediately; never downgrade to Git `origin` | Warn and fall back to Git `origin` | A broken config file or bad shell env var blocks sync until fixed or cleared. |
