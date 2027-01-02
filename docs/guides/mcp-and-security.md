# MCP Integration & Security Policy Guide

> [← Back to README](../../README.md) · [Cross-Machine Sync](cross-machine-sync.md) · [CLI Reference & Storage](cli-reference.md)

`arlog` enforces strict separation between **Tier-1 AI agents** (`AgentRecorded`, connected over offline stdio MCP) and **Tier-2 human operators** (`HumanCli`, running local CLI commands). This guide covers connecting AI coding tools via MCP, configuring proof execution policies in `.arlog/config.json`, and managing the out-of-workspace Tier-2 Policy Seal.

---

## 1. Connecting AI Agents via MCP

`arlog init` creates `.arlog/` and safely merges an `"arlog"` server entry into `.mcp.json` (preserving sibling MCP servers). Pass `--mcp-bin /abs/path/to/arlog` if `arlog` is not on your global `PATH`, or `--no-mcp-json` to skip `.mcp.json`.

MCP clients (Claude Code, Cursor, Codex, Antigravity, etc.) read `.mcp.json` and launch `arlog mcp` (**100% local and offline**; zero access to keystore secrets or network sync):

```json
{
  "mcpServers": {
    "arlog": {
      "command": "arlog",
      "args": ["mcp", "--default-actor", "claude-code", "--model-id", "claude-sonnet-4"]
    }
  }
}
```

- `stdout` is strictly reserved for JSON-RPC 2.0 frames; all diagnostics go to `stderr`.
- All tool schemas use `deny_unknown_fields` and return structured `{ code, message, remediation }` errors.

### Read-Only Audit Mode (`--read-only`)

For independent cross-model auditing (`redteam-review`), run a strictly read-only MCP server (6 read/audit tools, **zero ledger write surface**; `arlog_get_branch_state` only switches the process's in-memory active branch):

```bash
arlog mcp --read-only
```

---

## 2. MCP Tools Reference (11 Total; 6 Read-Only; 100% Offline)

| Tool | Read-Only Mode | Purpose |
| :--- | :---: | :--- |
| `arlog_get_state` | Yes | Fetch compact branch handoff (`<= 16 KiB`), task-scoped packet (`task`, `512..=8192` B, default `2048` B), or JSON state/packet |
| `arlog_get_recent_events` | Yes | Fetch recent events bounded by `limit` (`1..=1000`), optional `since_seq`, and `EventFilter` (`types`, `task`, `actor`, `stage`) with single-snapshot `scanned_tip_seq` |
| `arlog_verify_chain` | Yes | Verify the full BLAKE3 hash chain + Ed25519 attestations from `GENESIS` through branch tip |
| `arlog_get_branch_state` | Yes | Inspect branch state, list branches, or switch the MCP process's in-memory active branch |
| `arlog_get_audit_digest` | Yes | Inline BLAKE3 + attestation check + severity-ranked risk flags (`UNTRUSTED_MACHINE_SIGNATURE`, `CROSS_ENV_PROOF_MISMATCH`, etc.) |
| `arlog_get_proof_detail` | Yes | UTF-8-safe byte-ranged slice over persisted `Proof.output_snippet` + capture provenance (`env_passed_keys`, redaction/truncation metadata) |
| `arlog_append_event` | No | Append `rationale`, `tool_call`, `file_diff` (`path` or `paths`), or `state_update` (pointers, `claim`, `artifacts`, `COMPLETED` gated) |
| `arlog_run_proof` | No | Execute an allowlisted OS command directly with timeout, output cap, `GitStateBinding`, and `EnvFingerprint` |
| `arlog_run_proof_suite` | No | Execute a named zero-shell proof suite sequentially (fail-fast) and return `proof_seqs` |
| `arlog_request_human` | No | Submit `INFORM`, `COLLECT`, `AUTHORIZE`, or `ESCALATE` human requests (non-blocking `INFORM` persists in the log without adding a pending gate) |
| `arlog_record_decision` | No | Record a session-bound Tier-1 soft decision (cannot unlock hard gates or waive proofs) |

---

## 3. Proof Execution Policy (`.arlog/config.json`)

Proof execution is **deny-by-default** and forbids shell wrappers (`sh`, `bash`, `cmd`, `pwsh`, `env`, `xargs`, etc.). `.arlog/config.json` is strictly machine-local and is **never synced** across machines.

Manage allowlist, suite, and policy rules via CLI (all auto-seal `.arlog/config.json` under `.arlog/lock`):

```bash
arlog allowlist list
arlog allowlist add cargo --prefix fmt --prefix clippy --prefix test --timeout 300
arlog allowlist remove cargo
arlog suite list
arlog policy show
```

Every `arlog init` auto-seals `.arlog/config.json`, and `arlog init --preset <rust|node|pnpm|yarn|bun|go|python|python-uv>` populates stack defaults such as:

```json
{
  "required_completion_suite": "default",
  "suite_only": false,
  "require_git_binding": false,
  "denied_arg_patterns": ["--no-run", "--list"],
  "extra_watched_paths": [],
  "proof_env": {
    "mode": "scrub",
    "passthrough": ["CARGO_TARGET_DIR", "RUSTUP_TOOLCHAIN", "SCCACHE_DIR"],
    "extra_deny": ["AWS_*", "*_SECRET"]
  }
}
```

### Key Policy Controls

- **Configurable Proof Environment Scrubbing (`proof_env`):**
  - Runs child proof processes and toolchain probes under `"mode": "scrub"` (default) or `"inherit"` (temporary escape hatch).
  - Enforces a non-bypassable Hard Deny floor (`LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, `ARLOG_PASSPHRASE`, etc.) plus user `extra_deny` patterns (exact, prefix `*`, suffix `*`).
  - Preserves a built-in safe baseline (including Windows `USERPROFILE`, `SYSTEMROOT`, `PATHEXT`, `APPDATA`, `LOCALAPPDATA`, `SystemDrive`) + stack preset passthroughs, and injects `NO_COLOR=1` in scrubbed mode when allowed.
  - Proof events record `env_scrubbed` and sorted `env_passed_keys` (key names only—never values). `RED` scrubbed proofs surface passthrough hints; `inherit` proofs raise `PROOF_ENV_UNSCRUBBED` in `arlog_get_audit_digest`.
  - *Migration note (`v2.2.0+`):* If a legacy repo depends on unlisted shell variables during tests, add their names to `proof_env.passthrough` (or set `"mode": "inherit"` temporarily). Existing `v1.0–v2.1` configs without `required_completion_suite` keep it unset (`null`).
- **Required Suite Completion Gate (`required_completion_suite`):**
  - Prevents cherry-picked or partial fail-fast proof submissions at `COMPLETED` time by verifying canonical `(program, args)` BLAKE3 coverage (`cmd_blake3`) across every required suite step on the current workspace state.
  - Exposes `completion_gate.required_suite` in `arlog_get_state`, rejects incomplete completions with `REQUIRED_SUITE_INCOMPLETE` (superseded by Tier-2 human waivers), keeps `arlog verify`/`replay` deterministic, and flags missing coverage on legacy/cross-machine tasks as `MISSING_REQUIRED_SUITE_PROOF`.
- **Subprocess, Windows & Stale-Proof Hardening:**
  - Opt-in `suite_only`, `denied_arg_patterns` (presets block vacuous `--no-run`/`--collect-only`/`-run ^$` flags), hardened read-only git probes (`core.fsmonitor=false`, `core.hooksPath=/dev/null`, `protocol.ext.allow=never`), optional fail-closed external `proof_sandbox` wrapper, lock-held freshness capture, submodule + bounded in-workspace symlink + `extra_watched_paths` digesting (with bounded `digest_truncated` diagnostics), opt-in `require_git_binding`, opt-in clean-tree `allow_cross_task_proof_reuse`, verifiable Tier-2 `--waive-proof --waiver-kind non-code` waivers, and branch-wide blocking gate freeze.
  - On Windows, bare allowlisted commands resolve `.exe` → `.cmd` → `.bat` strictly outside the workspace `PATH`, fail closed on `cmd.exe` metacharacters for `.cmd`/`.bat` invocations, and run under kernel-enforced Windows Job Object (`win32job`) child-tree containment (with System32-pinned `taskkill.exe` fallback on nested-job-restricted hosts).
  - Persisted `output_snippet` undergoes linear `O(n)` ANSI escape stripping before redaction and byte-cap checks (exact raw bytes remain hashed in `output_blake3`).
  - Advisory audit flags in `arlog_get_audit_digest`: `ZERO_TESTS_DETECTED` (including Vitest `"no test files found"`), `TEST_SUITE_MODIFIED` (diff-level heuristic + runner manifests), `ABANDONED_FAILED_TASK`, `EXTERNAL_SYMLINK_IN_TREE`, `POST_COMPLETION_DRIFT`, `CROSS_ENV_PROOF_MISMATCH`.
- **Cross-Machine Proof Attestation:**
  - OS-verified proofs record a bounded `EnvFingerprint` (OS, arch, toolchain `<= 512 B`). Remote attested `GREEN` proofs are accepted on matching clean commits while surfacing `CROSS_ENV_PROOF_MISMATCH` warnings (set `require_local_env_proof: true` in local config to require local re-proofs).
- **Prompt-Injection Defense:**
  - Strips invisible Unicode spoof characters (Tag chars `U+E0000..=U+E007F`, ZWSP, BiDi, ANSI) and applies explicit `UNTRUSTED_DATA_NOT_INSTRUCTIONS` framing across YAML handoffs, Markdown reports, `AuditDigest`, `ProofDetail`, MCP `arlog_get_recent_events`, and embedded skill/MCP instructions.

---

## 4. Out-of-Workspace Tier-2 Policy Seal

To prevent Tier-1 agents from editing `.arlog/config.json` to weaken proof rules mid-session, `arlog` seals `.arlog/config.json` via its BLAKE3 digest outside the repository:

- **Linux / macOS:** `~/.config/arlog/policies/` (or `$XDG_CONFIG_HOME/arlog/policies/`)
- **Windows:** `%APPDATA%\arlog\policies\` (with fail-closed detection of legacy `%HOME%\.config\arlog\policies\` seals)
- **Override:** `$ARLOG_POLICY_DIR`

```bash
arlog policy status             # Inspect seal status (exits 3 on tamper/invalid seal)
arlog policy seal               # Re-seal after manual edits to .arlog/config.json
```

> **Important:** `arlog init`, `arlog allowlist add|remove`, `arlog suite add|remove`, and `arlog policy set|env|denied-args|watched-paths` all automatically update the policy seal under `.arlog/lock`. After any **manual** edit to `.arlog/config.json`, run `arlog policy seal` so MCP writes/proofs and CLI `prove` / policy mutations do not fail closed with `CONFIG_SEAL_MISMATCH` (`exit 3` on CLI). Read-only audit tools remain online during a seal mismatch.
