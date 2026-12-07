# Requirements Brief: 16 — Ergonomic Admin, Session Rollover & Built-In Onboarding

**Status:** LOCKED  
**Slice:** `16-ergonomic-admin-session-rollover`  
**Architecture Reference:** `docs/BLUEPRINT.md`, `docs/DOGFOOD_GUIDELINE.md`, `docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`

---

## 1. Problem & Success Criteria

Dogfooding `arlog` across multi-day repositories exposed four recurring operational frictions: (1) initializing a workspace leaves an empty allowlist that blocks the first verification run until a human hand-edits `.arlog/config.json`; (2) long-running work accumulates across days and releases inside one monolithic session because there is no clean session rollover verb; (3) agent actor identifiers drift across MCP clients and lack optional model provenance for cross-model auditing; and (4) onboarding new projects or agents requires manually copying the `arlog-ops` skill file out-of-band while MCP clients receive no built-in protocol instructions on handshake.

Success is observable when Tier-2 human operators can manage allowlist entries atomically via `arlog allowlist add/list/remove`, opt into curated language presets via `arlog init --preset <rust|node|go|python>` (while unflagged `arlog init` stays deny-by-default with read-only manifest hints), roll over cleanly to a new genesis-anchored session via `arlog session new [--carry-open]` with recorded `parent_session` lineage and event-seeded carryover, configure deterministic MCP actor and optional `model_id` defaults via CLI flags and environment variables without polluting Tier-2 CLI human attribution, install or print the version-matched bundled `arlog-ops` skill via `arlog skill print/install` with strict overwrite and symlink safety, receive concise operational `instructions` during MCP `initialize`, and preserve 100% BLAKE3 hash-chain and replay compatibility with all existing v1 ledgers.

## 2. Explicit Non-Goals

- Filtered `arlog tail`, `arlog stats`, `arlog mcp --read-only`, cross-model audit digest, and byte-ranged proof drill-down — deferred to Slice 17.
- Silent auto-population of allowlists during plain `arlog init` without an explicit `--preset` flag.
- Applying `ARLOG_ACTOR` to Tier-2 human CLI commands (`decide`, `approve`, `revoke`, `unhalt`).
- Carrying over prior proofs, git bindings, Tier-1 session-bound decisions, or proof waivers across `arlog session new --carry-open`.
- Fetching skills over the network at runtime or adding external dependencies.

## 3. Actors & Trust Model

- **Tier-2 Human Operator (CLI):** Exclusively owns `.arlog/config.json` mutations (`allowlist`, `init --preset`), session rollover (`session new`), and host filesystem skill installation (`skill install`). Human CLI decision commands continue to default to `"human-cli"` unless explicitly overridden via `--actor`.
- **Tier-1 AI Agent (MCP):** Supplies optional self-reported `actor` and `model_id` metadata on MCP calls (or inherits MCP server defaults). Treated as untrusted for authority: cannot impersonate `arlog-verifier`, cannot invoke Tier-2 allowlist or session-rollover mutations, and `model_id` is strictly informational provenance never used for authorization.
- **Host Filesystem & Environment (Untrusted Edge Cases):** Target skill directories may already contain customized files or symlinks; environment variables (`ARLOG_ACTOR`, `ARLOG_MODEL_ID`) or MCP `clientInfo.name` may be malformed, oversized, contain control characters, or attempt verifier impersonation; workspace branches may be halted or concurrently accessed by an active MCP server during session rollover.

## 4. Core Invariants & Hard Bounds

1. **Deny-by-Default Preserved:** Plain `arlog init` always initializes an empty allowlist and empty proof suites; `--preset` is strictly opt-in. `arlog allowlist add` requires at least one prefix unless `--allow-any-args` is explicitly passed, forbids all 17 shell/command wrappers, validates full config constraints, and writes atomically under exclusive workspace lock.
2. **Event-Seeded Genesis Rollover Invariant:** `arlog session new` creates a fresh `YYYY-MM-DD-NNN` session with `default_branch: "main"`, records `parent_session` in session/branch metadata, and swaps `.arlog/HEAD` atomically under exclusive lock. When `--carry-open` is passed, open tasks (`PENDING`, `IN_PROGRESS`, `BLOCKED`, `FAILED`), unresolved pending human gates targeting carried tasks, non-superseded non-waiver Tier-2 decisions, and active `current_goal` are appended as explicit genesis-anchored events in the new session so `verify` and `replay` remain 100% deterministic from `GENESIS`.
3. **Halt & Gate Safety on Rollover:** `arlog session new` refuses to roll over from a halted source branch; carried `BLOCKED` tasks carry their unresolved blocking gates so rollover never silently unblocks gated work.
4. **Actor & Model Provenance Separation:** MCP actor precedence is explicit per-call `actor` > `arlog mcp --default-actor` > `ARLOG_ACTOR` > sanitized `initialize.clientInfo.name` > `"agent-mcp"`. MCP `model_id` precedence is explicit per-call `model_id` > `arlog mcp --model-id` > `ARLOG_MODEL_ID` > omitted. `ARLOG_ACTOR` never affects Tier-2 CLI commands.
5. **100% v1 Hash-Chain Compatibility:** `model_id` on events and `parent_session` on session/branch metadata are additive optional fields omitted when absent, keeping all existing v1 events byte-identical with unchanged BLAKE3 hashes.
6. **Hard Resource Bounds:**
   - Daily session sequence range: `001..=999` per UTC date (`999` sessions/day ceiling).
   - `actor` and `model_id` identifiers: `1..=128` bytes, printable non-control UTF-8, forbidding `arlog-verifier`.
   - Allowlist config limits remain unchanged: `<= 128` rules, `<= 32` prefixes per rule, timeout `1..=3,600` seconds.
   - Bundled `skills/arlog-ops/SKILL.md` size ceiling: `<= 32,768` bytes (`32 KiB`).
   - MCP `initialize` `instructions` payload ceiling: `<= 2,048` bytes (`2 KiB`).
   - Compact YAML handoff total ceiling remains strictly `<= 16,384` bytes (`16 KiB`).

## 5. Failure & Edge-Case Policy

- **Halted source branch on `arlog session new`:** Fail closed with integrity/halted error; require `arlog unhalt` before rollover.
- **Session ID exhaustion (`999` sessions on same UTC date):** Fail closed without mutating `.arlog/HEAD` or overwriting existing session directories.
- **Duplicate program in `arlog allowlist add`:** Fail closed unless `--replace` is passed; `arlog allowlist remove` fails closed if program is absent.
- **Wildcard allowlist attempt without flag:** `arlog allowlist add <PROGRAM>` with no `--prefix` and no `--allow-any-args` fails with CLI usage/validation error.
- **Invalid explicit actor or model configuration:** Empty, oversized (`> 128` bytes), control-character, or `arlog-verifier` values in `arlog mcp --default-actor`, `ARLOG_ACTOR`, `arlog mcp --model-id`, or `ARLOG_MODEL_ID` fail fast at MCP server startup; untrusted `clientInfo.name` sanitizes and falls back to `"agent-mcp"`.
- **Host file safety in `arlog skill install`:** Rejects global ledger flags (`--branch`, `--tz`) and fails closed if target file already exists without `--force`, or if the destination file or `arlog-ops` directory is a symlink; writes atomically via temp file and rename.
- **Concurrent MCP server during session rollover:** Because `.arlog/HEAD` swaps atomically under exclusive lock and reads reload `HEAD`, an open MCP server cleanly observes the new session on subsequent calls (or returns `BRANCH_NOT_FOUND` with remediation if its active branch does not exist in the new session).

## 6. Open Risks / Deferred Decisions

- Automatic pruning or archival compression of old session directories under `.arlog/sessions/` — `DEFERRED` (sessions remain immutable local audit trails).
- Cross-session query aggregation (`arlog status --across-sessions` or cross-session audit digests) — `DEFERRED` to Slice 17 / v2.0.
- Interactive TUI wizard for allowlist/preset setup — `DEFERRED` (keep CLI deterministic and scriptable).

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Session rollover state representation** | Event-seeded fresh genesis chain with `parent_session` metadata | Snapshot-only state seeding without carryover events | Carryover appends initial synthetic events to the new ledger, in exchange for 100% pure `GENESIS`-to-tip cryptographic replay and verification |
| **Rollover gate & waiver policy** | Carry unresolved blocking gates for open tasks; never carry Tier-1 decisions or proof waivers | Drop pending gates on rollover, or carry waivers forward | Operators must re-verify or re-waive open tasks in the new session, in exchange for preventing rollover from silently bypassing human blocks or stale-proof rules |
| **Duplicate allowlist rule behavior** | Fail closed on existing program unless `--replace` is explicitly given | Silent prefix merge on duplicate `add` | Updating an existing rule requires passing `--replace` (or remove + add), in exchange for explicit, predictable, auditable config state |
| **Allowlist prefix requirement** | Require at least one `--prefix` unless `--allow-any-args` is explicitly passed | Allow empty prefix list by default | One extra flag when intentionally allowing arbitrary arguments, in exchange for preventing accidental wildcard execution allowlisting |
| **`ARLOG_ACTOR` scope** | MCP-only (precedence below explicit per-call `actor` and `--default-actor`, above `clientInfo.name`) | Share `ARLOG_ACTOR` with Tier-2 CLI human commands | Humans customizing CLI actor still pass `--actor`, in exchange for guaranteeing agent shell environment variables never spoof human CLI attribution |
| **`arlog init --preset` scope** | Populate narrow safe allowlist rules plus a starter `default` proof suite; plain `init` stays empty with read-only manifest hint | Allowlist-only preset without starter suite, or auto-enabling presets on plain `init` | Starter suites may need project-specific edits in `.arlog/config.json`, in exchange for immediate one-command `arlog prove --suite default` ergonomics without weakening deny-by-default |
| **MCP `initialize` onboarding payload** | Concise hard-capped `<= 2 KiB` operational instructions plus bundled `arlog skill print/install` (`<= 32 KiB` embedded skill) | Dump full `SKILL.md` into every MCP `initialize` response | Agents needing full reference details invoke `arlog skill print` or installed skill file, in exchange for saving ~9 KiB of prompt context on every MCP session handshake |
