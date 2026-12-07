# Requirements Brief: 15 — Git State Binding & Stale-Proof Guard

**Status:** LOCKED  
**Slice:** `15-git-state-binding`  
**Architecture Reference:** `docs/BLUEPRINT.md`, `docs/DOGFOOD_GUIDELINE.md`, `docs/adr/0005-dogfood-anchored-v1-2-roadmap.md`

---

## 1. Problem & Success Criteria

Dogfooding `arlog` and cross-model review analysis revealed a core verification integrity gap: an OS-verified `GREEN` proof currently attests only that a command exited zero at some point in the past, without cryptographically binding that proof to the exact repository state it tested. An agent or operator can run a passing proof, edit source or test files afterward (or mutate files during a test run), and still mark a task `COMPLETED` against the stale proof. Separately, operators inspecting the ledger cannot correlate proofs to git commits without manual timestamp matching, and MCP tool failures lack standardized machine-actionable remediation hints.

Success is observable when every new proof run captures git workspace state both before and after execution behind a pure outbound workspace-state port (backed by a NUL-delimited git CLI adapter with explicit non-git fallback), attaches a deterministic cryptographic binding (`HEAD` state, dirty flag, working-tree digest, untracked policy, truncation flag, and mid-proof mutation flag) additively to the recorded `Proof` event, strictly rejects `COMPLETED` state updates whenever any referenced proof is stale, mutated mid-run, truncated, or mismatched against the current workspace (unless backed by a Tier-2 human proof waiver), surfaces compact git provenance in dashboard, Markdown report, and handoff proof lines without violating the `16,384`-byte handoff ceiling, emits bounded structured `remediation` hints across all actionable MCP errors, and preserves 100% BLAKE3 hash-chain and replay compatibility with all legacy v1 ledgers.

## 2. Explicit Non-Goals

- Configurable downgrade or disable switch for stale-proof enforcement (strict fail-closed is unconditional; Tier-2 human proof waiver is the sole escape hatch).
- Ergonomic allowlist CLI helpers, `arlog init --preset`, `arlog session new`, or `ARLOG_ACTOR` — deferred to Slice 16.
- Filtered `arlog tail`, `arlog stats`, `arlog mcp --read-only`, cross-model audit digest, or byte-ranged proof drill-down — deferred to Slice 17.
- Shell execution or direct filesystem/process calls inside core domain/service layers.
- Rewriting or breaking legacy v1 ledger event hashes, existing `arlog_*` MCP tool names, or existing v1 snapshot compatibility.

## 3. Actors & Trust Model

- **Tier-2 Human Operator (CLI):** Owns `.arlog/config.json` (including optional untracked-file hashing policy), inspects git provenance in `arlog status` and `arlog report`, and holds exclusive authority to issue Tier-2 proof waivers (`arlog decide --waive-proof`) when an exceptional stale or truncated completion must proceed.
- **Tier-1 AI Agent (MCP):** Executes allowlisted proofs or proof suites and submits `state_update` completions. Treated as untrusted with respect to claiming proof freshness: cannot forge or supply git bindings, cannot bypass stale/mutated/truncated proof rejection, and receives structured error codes with bounded remediation guidance.
- **Workspace & Git Environment (Untrusted/Adversarial Edge Cases):** Repositories may contain non-UTF-8 or control-character filenames, spaces/newlines in paths, unborn `HEAD` (freshly initialized repos with zero commits), submodules/symlinks, oversized untracked binaries, concurrent edits during proof runs, or broken/missing `git` binaries.

## 4. Core Invariants & Hard Bounds

1. **Hexagonal Purity & Direct Invocation:** Core domain and service modules never invoke git or read workspace files directly; all inspection runs through an outbound workspace-state port whose adapter invokes `git` directly (zero shell wrappers) with NUL-delimited porcelain output.
2. **Pre- and Post-Execution Binding Invariant:** Every proof execution probes workspace state both immediately before and immediately after command execution. If the pre- and post-execution states differ (mid-proof mutation), the `Proof` event is still durably appended to preserve audit truth, marked explicitly as mutated during execution, and permanently ineligible to satisfy `COMPLETED`.
3. **Strict Fail-Closed Freshness Invariant:** On `StateUpdate(COMPLETED)` backed by a single proof or proof set, `arlog` probes current workspace state and rejects completion if **any** referenced proof: (a) was marked mutated mid-proof, (b) has a truncated digest or the current workspace has a truncated digest, (c) differs in git-repository presence, `HEAD` state, dirty status, untracked policy, or working-tree digest from the current workspace, or (d) fails workspace probing inside a git repository. Only legacy pre-Slice-15 proofs (absent git binding), clean `not_a_git_repo -> not_a_git_repo` pairs, and Tier-2 human proof waivers bypass comparison.
4. **Git-Native Deterministic Digest Invariant:** Working-tree digest computation respects `.gitignore`, handles unborn `HEAD` cleanly, processes sorted NUL-delimited status entries deterministically across platforms, incorporates staged/index state, unstaged tracked changes, and untracked non-ignored files per configured untracked policy (default: hash non-ignored untracked file contents; optional Tier-2 config overrides: names-only or ignore).
5. **Hard Resource Bounds:**
   - Git probe subprocess timeout: `5` seconds per probe.
   - Maximum git porcelain stdout buffer: `4 MiB` (`4,194,304` bytes).
   - Maximum dirty/untracked files hashed per probe: `1,000` files.
   - Maximum bytes hashed per individual file: `1 MiB` (`1,048,576` bytes).
   - Maximum total file bytes hashed per probe: `16 MiB` (`16,777,216` bytes).
   - Structured MCP error `remediation` hint length: `<= 256` bytes.
   - Compact YAML handoff total ceiling remains strictly `<= 16,384` bytes (git token appears only as a compact inline indicator on `proof` delta events).
6. **100% v1 Hash-Chain Backward Compatibility:** The new git binding field on `Proof` events is optional and omitted from JSON serialization when absent, keeping all legacy v1 events byte-identical with identical BLAKE3 hashes.

## 5. Failure & Edge-Case Policy

- **Non-git workspace (no git repository):** Records an explicit non-git binding on `Proof`; `COMPLETED` succeeds when current workspace is also cleanly non-git.
- **Git failure or timeout inside a git repository:** Any git error other than clean "not a git repository" (missing binary when `.git` exists, corrupt index, non-zero exit, stdout exceeding `4 MiB`, or timeout exceeding `5s`) fails closed on both proof recording and `COMPLETED` validation—never silently downgrading to non-git.
- **Git-ness transition between proof and completion:** Deleting `.git` after a bound proof, or initializing git after a non-git proof, fails closed on `COMPLETED` with stale-proof rejection.
- **Mid-proof workspace mutation (`before != after`):** Appends the `Proof` event with the mutated flag set (so execution history is never hidden) and rejects any subsequent `COMPLETED` referencing that proof.
- **Digest truncation (`> 1,000` files, per-file `> 1 MiB`, or total `> 16 MiB`):** Records the `Proof` event with truncation flagged, and fails closed on `COMPLETED` with remediation to commit/ignore large files or obtain a Tier-2 human waiver.
- **Stale proof or proof-set mismatch on `COMPLETED`:** Rejects before ledger mutation with a dedicated stale-proof error and structured MCP `remediation` directing the caller to re-run verification or request a Tier-2 waiver; if any single proof in a multi-proof set is stale, the entire completion is rejected.
- **Symlinks, deleted files, or race during hashing:** Deleted/missing tracked entries hash their status marker without crashing; symlinks hash their link target rather than following links outside the workspace (preventing directory traversal and symlink loops).
- **Actionable MCP errors:** All actionable MCP error codes return a consistent structured envelope carrying error code, sanitized message, and bounded `remediation` text (`<= 256` bytes).

## 6. Open Risks / Deferred Decisions

- Git submodule nested dirty-state recursion beyond top-level git porcelain status reporting — `DEFERRED` (rely on git porcelain's own submodule status entry).
- Selective path-exclusion ignore lists specifically for `arlog` (beyond `.gitignore`) — `DEFERRED` (rely on `.gitignore` and Tier-2 `untracked_policy` config).
- Cross-model audit risk flags summarizing mutated/truncated/waived proofs — `DEFERRED` to Slice 17.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Stale-proof enforcement mode** | Strict fail-closed on `COMPLETED` with Tier-2 human waiver as sole escape hatch | Configurable `warn`/`off` mode in config | Any edit after running proofs (including doc tweaks) requires re-running proofs or a human waiver, in exchange for airtight non-bypassable verification guarantees |
| **Proof execution capture timing** | Capture workspace state both before and after proof execution | Post-capture only, or pre-capture only | Doubles lightweight git probes per proof run and rejects tests that mutate tracked/untracked workspace files, in exchange for eliminating mid-proof TOCTOU tampering |
| **Mid-proof mutation handling** | Durably append the `Proof` event marked mutated, and reject it at `COMPLETED` | Abort and discard the `Proof` event | Mutated proof attempts remain visible in the ledger history, in exchange for preserving honest execution auditability while blocking stale completion |
| **Default untracked file policy** | Hash non-ignored untracked file contents (respecting `.gitignore`), with optional Tier-2 config override (`names_only` / `ignore`) | Ignore all untracked files by default | Extra I/O when large un-ignored scratch files exist (bounded by caps), in exchange for catching newly created un-staged source/test files |
| **Digest truncation policy** | Fail closed on `COMPLETED` whenever proof or current digest is truncated | Allow completion with a warning if truncated prefixes match | Huge un-ignored dirty trees block `COMPLETED` until cleaned, gitignored, or waived, in exchange for refusing false freshness claims over unhashed bytes |
| **Structured MCP `remediation` rollout** | Add bounded `remediation` across all actionable MCP error codes in Slice 15 | Add `remediation` only on stale-proof errors | Slightly broader MCP protocol/test touch surface now, in exchange for one uniform agent-recovery contract across the entire MCP server |
| **Projection footprint** | Compact inline git token on `proof` items in handoff, dashboard, and Markdown report | Full digest/metadata block in handoff, or ledger-only until Slice 17 | Minimal ~15–25 B per proof in `delta_events` (still strictly within `16 KiB`), in exchange for immediate commit-to-proof traceability (Dogfood G9) |
