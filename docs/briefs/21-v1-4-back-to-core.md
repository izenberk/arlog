# Requirements Brief — Slice 21: v1.4.0 Back to Core (Prune 3-Seat Orchestration, Retain Context Bus & Claims)

## 1. Problem & Success Criteria

Dogfooding `v1.3.0`/`v1.3.1` proved that 3-seat orchestration (Human in backseat → Master Agent → Sub-Agents) conflicts with `arlog`'s 2-seat core identity (Human in passenger seat as Gatekeeper, Agent as Driver) and erodes Efficiency, Observability, Portability, and Safety across the 6 Engineering Pillars. With `v1.3.x` archived under git tag `archive/v1.3-orchestration`, `v1.4.0` re-routes `main` back to the lean 2-seat core while keeping every `v1.3` improvement that strengthens the pillars.

Observable success criteria:
1. All 3-seat orchestration governance (modes, autonomous grants, 4-role MCP flags/configs, Step Contracts, audit-round circuit breakers, lineage trails, and the dedicated auditor verdict tool) is cleanly removed from CLI, MCP, domain, projectors, diagnostics, and bundled skills.
2. All retained `v1.3` legacy capabilities (Cross-Session Context Bus, single-writer task claims, multi-path file diffs, superseded proof risk downgrades, projection bugfixes, and split slim skill) remain fully functional and verified.
3. All `v1.0–v1.2` ledgers and ledgers using only retained Context Bus / Claim / multi-path diff fields verify identically with zero BLAKE3 chain regressions, and existing `.arlog/config.json` files carrying legacy orchestration keys load cleanly.
4. Bundled `arlog-ops` skill shrinks noticeably below its 8 KiB ceiling with zero orchestration rules, and the full Rust quality gate passes with zero warnings.

## 2. Explicit Non-Goals

- Re-introducing or retaining any 3-seat orchestration features (orchestration modes, master autonomous grants, role-scoped MCP servers, Step Contract phases, task classes, audit verdicts, circuit breakers, or phase lineage).
- Maintaining read-only backward deserialization or BLAKE3 hash shims for removed `v1.3` orchestration event fields.
- Adding custom deprecation messages or migration subcommands for removed CLI flags or MCP tools/fields.
- Editing human-owned `docs/BLUEPRINT.md` (superseded cleanly via `ADR-0007`) or adding any new external dependencies.
- Implementing `v2.0` cross-machine networking or sync.

## 3. Actors & Trust Model

- **Human Operator (Tier-2, Passenger Seat):** Trusted local administrator operating exclusively via CLI (`init`, `goal`, `decide`, `approve`, `revoke`, `claim`, `unhalt`, `allowlist`, `session new`, `fork`, `status`, `report`, `tail`, `verify`, `replay`, `skill`, `update`). Sole authority for hard gates, proof waivers, forced claim takeovers without Tier-1 limits, and branch recovery.
- **Local AI Agent (Tier-1, Driver):** Untrusted/scoped local MCP caller using the 11 standard read/write tools (`arlog mcp`). Subject to single-writer claim ownership, OS-verified proof gating, stale-proof checks, allowlist enforcement, and secret redaction.
- **Read-Only Reviewer / Auditor (Read-Only):** Local MCP caller launched with `--read-only`, restricted strictly to the 6 read/audit tools with zero mutation surface.
- **Concurrency:** Local multi-process access serialized under exclusive file locking with an anti-swarm cap of at most 1 active mutating task claim per branch and unlimited concurrent read-only readers.

## 4. Core Invariants & Hard Bounds

1. **Hexagonal & Safety Purity:** Pure domain core with zero direct OS/filesystem/network access, zero unsafe code, release unwind preserved so lock and RAM-zeroization guards always execute, and stdout strictly reserved for JSON-RPC frames in MCP mode.
2. **Hash-Chain Continuity:** Existing `v1.0–v1.2` + retained Context Bus / Claim / multi-path diff ledgers verify byte-for-byte identically; removed `v1.3` orchestration fields feed zero bytes and do not exist in the domain schema.
3. **Single-Writer Claim Exclusivity:** Maximum `1` active mutating task claim per branch; unauthorized mutations or second claims fail closed and record a security audit violation; terminal `COMPLETED` or `CANCELLED` transitions auto-release active claims.
4. **Hard Numeric Bounds (Retained Unchanged):**
   - Task-scoped handoff packet: `512` to `8,192` bytes (default `2,048` bytes).
   - Task pointers: `spec_path` up to `512` bytes; `context_files` up to `16` entries (`512` bytes each); `depends_on` up to `8` task identifiers; `latest_rationale_summary` up to `256` bytes.
   - Forced claim reclaim reason: non-empty, up to `1,024` bytes.
   - Multi-path file diff: up to `32` paths, `512` bytes each (redacted and clamped post-redaction).
   - Embedded docs & protocol caps: core `SKILL.md` hard cap `<= 8,192` bytes (target `<= 5,500` bytes post-prune), CLI reference `<= 16,384` bytes, MCP `initialize.instructions <= 2,048` bytes.
   - Audit digest: `512` to `16,384` characters.
5. **Secret Redaction & Zeroization:** All retained user-supplied fields (`spec_path`, `context_files`, reclaim `reason`, file diff `path`/`paths`/`summary`, rationale, notes) are redacted before persistence with sensitive buffers zeroized on drop.

## 5. Failure & Edge-Case Policy

- **Removed CLI commands/flags (`mode`, `mcp --role`, `ARLOG_ROLE`):** Fail closed via standard unknown-command/unknown-argument rejection (`ARLOG_ROLE` ignored as an ordinary unused environment variable, never conferring special behavior).
- **Removed MCP tools (`arlog_submit_audit_verdict`) and fields (`phase`, `audit_verdict`, `task_class`, `step_contract`, `spec_approval_seq`):** Fail closed with standard unknown-tool / unknown-field rejection (`deny_unknown_fields`).
- **Legacy `v1.3` `.arlog/config.json`:** Unknown legacy orchestration keys (`orchestration_mode`, `max_audit_rounds`, `autonomous_max_tasks`) are silently ignored on read and omitted when config is rewritten so existing repositories upgrade cleanly without halting.
- **Legacy `v1.3` session `.jsonl` logs containing removed event fields:** Fail deserialization or hash verification cleanly; operators roll over to a fresh `v1.4` session or inspect archived sessions using the `archive/v1.3-orchestration` binary.
- **Superseded dirty/truncated proofs:** Non-cited dirty or truncated proofs on a task downgrade to a low-severity superseded proof risk once superseded by a newer clean OS-verified green proof (or clean completion evidence); workspace-mutation and unverified-proof violations never downgrade.
- **Pruned docs on `main`:** Completed Slice 18–20 briefs and specs are removed from `main` (preserved permanently on `archive/v1.3-orchestration`) to keep `docs/` focused on active work.

## 6. Open Risks / Deferred Decisions

- **Cross-Machine Writer Leases & Auth (`DEFERRED` to `v2.0`):** Extending single-writer local claims to cross-machine leases and adding remote transport/auth remain deferred to `v2.0`.
- **Updating `docs/BLUEPRINT.md` §14 (`DEFERRED` to human owner):** Left untouched per ownership boundaries; `ADR-0007` serves as the authoritative superseding record.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| Archive vs. delete `v1.3` history | Preserve under `archive/v1.3-orchestration`, prune on `main` for `v1.4.0` | Rewrite git history back to `v1.2.0`; keep orchestration opt-in on `main` | Adds a minor version bump (`v1.4.0`) instead of `v1.2.1`, while preserving clean linear history |
| Single-writer task claims | Retain Slice 18 `claim`/`release`/`reclaim` (cap `1`/branch) | Remove claims entirely for minimal surface | Keeps ~400 lines of claim logic and one extra CLI subcommand in exchange for Pillar 3 multi-process safety |
| Legacy `v1.3` ledger schema | Clean removal of orchestration event/hash fields; tolerant `.arlog/config.json` read | Keep permanent read-only `v1.3` deserialization & hash shim | Old `v1.3` sessions with orchestration events cannot verify under `v1.4` and require fresh session rollover or archived binary |
| Removed CLI/MCP surfaces | Standard fail-closed unknown command/field rejection | Custom deprecation shims & migration warnings | Stale prompts referencing `v1.3` flags get generic parse errors instead of bespoke migration hints |
| `docs/BLUEPRINT.md` §14 | Leave human-owned doc untouched; supersede via `ADR-0007` | Edit `BLUEPRINT.md` during `v1.4` slice | Readers of `BLUEPRINT.md` §14 must follow `ADR-0007` until the human owner refreshes the blueprint |
