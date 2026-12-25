# Requirements Brief 44 — Incremental Filestore & Single-Pass Verification (`v2.5.0`)

- **Status:** FROZEN
- **Release Target:** `v2.5.0` (Phase 3, Slice 44 — zero new crates, zero new MCP tools, zero CLI/JSON breaking changes; version bump deferred to Slice 45)
- **Origin:** `ADR-0010` Phase 3 (Slice 44), `docs/ROADMAP.md`, and the 6 Engineering Pillars in `docs/BLUEPRINT.md`

## 1. Problem & Success Criteria

Routine ledger writes and reads currently re-parse and re-hash the entire local branch log from byte zero (`O(N^2)` total work across `N` appends), full-chain assembly clones every event twice in memory, `verify` reads the ledger twice and hashes every event three times across three separate locks, point/tail lookups scan from genesis, markdown reports take two separate locks, `session new` reads full ancestry even without `--carry-open`, and workspace lock acquisition parses configuration redundantly.

**Success Criteria:**
1. **Incremental Verified Tip Checkpointing:** Routine write transactions and state loads validate a plain-text verified tip checkpoint persisted in the branch state snapshot and scan/verify only newly appended delta tail bytes (`O(delta)` work per append/load, `O(1)` when caught up), automatically falling back to a full local scan on missing, misaligned, or anomalous checkpoints while preserving Split Crash Recovery (quarantine torn tail vs. halt on genuine corruption).
2. **Zero Double-Cloning in Full-Chain Assembly:** Full-chain assembly retains only minimal fork-anchor linkage metadata across ancestor segments and moves events without duplicating event payloads in memory, with zero extra pass on non-forked branches.
3. **Single-Pass Verification (`verify` & `arlog_verify_chain`):** Chain integrity and Ed25519 attestation verification execute under a single shared workspace lock (covering both ledger segments and machine registry) with one strict ledger read and one cryptographic hash pass per event, preserving exact output formats and error precedence.
4. **Backward-Segment Scanning (`read_recent`, `read_event`):** Tail reads, empty-filter `tail --follow` polls, single-event inspections (`show`, `proof-detail`), and write-transaction event lookups scan segments newest-to-oldest (crossing into parent branches only as needed), verifying every visited event and fork seam while skipping older unvisited segments.
5. **Hot-Path Lock & Parse Cleanups:** Markdown report rendering captures branch state and events under a single shared lock; `session new` without `--carry-open` skips ancestor full-chain loading while still verifying source branch existence, non-halted status, and incremental local tip reconciliation; locked operations that do not use workspace configuration stop parsing it, and workspace lock helpers reuse pre-lock parsed configuration only when locked raw bytes are byte-for-byte identical.

## 2. Explicit Non-Goals

- Cross-platform Unix secure-file consolidation, process-group RAII unification, Windows Job Object cleanup, inbound port reconciliation, and large-module decomposition (deferred to Slice 45).
- Bumping crate version to `2.5.0` or cutting a `v2.5.0` changelog/release entry (deferred to Slice 45 completion).
- Binary sidecar index files, background compaction daemons, or database engines (preserves plain-text Observability and daemonless Portability).
- Weakening full-chain cryptographic verification in `verify`, `audit`, `unhalt`, `replay`, or `sync` export/import.
- Adding new crates, new MCP tools, or breaking existing CLI/JSON schemas or `v1.0–v2.4` BLAKE3 / bundle formats.
- Modifying human-owned `docs/BLUEPRINT.md` or `AGENTS.md`.

## 3. Actors & Trust Model

- **Local CLI & MCP Callers (Tier-1 Agent & Tier-2 Human):** Concurrent multi-process readers and writers coordinated exclusively through transactional workspace file locks. Read-only and session-pinned callers MUST never mutate on-disk state.
- **On-Disk Ledger & Snapshot Files (Untrusted / Crash-Prone):** Segment files, branch metadata, state snapshots, checkpoints, and machine registries may be partially written after power loss, manually edited, truncated, symlinked, or upgraded from `v1.0–v2.4`. Append-only event segments remain the Single Source of Truth; state snapshots and checkpoints are strictly derived and untrusted until validated.
- **Concurrency:** Single exclusive writer or multiple concurrent shared readers per workspace lock; single-lock atomic snapshots eliminate lock-gap races between state/events (`report`) and chain/registry (`verify`).

## 4. Core Invariants & Hard Bounds

1. **Pillar Alignment:** Preserve Hexagonal purity in core modules, zero `unsafe`, unwind-on-panic RAII drop guards, zero async runtime, offline MCP, plain-text inspectability, and identical cross-platform semantics (no OS-specific `mtime`/`inode` caching heuristics).
2. **Strict Backward & Sync Compatibility:** Checkpoint metadata is strictly additive and omitted when absent; `v1.0–v2.4` ledgers without checkpoints load cleanly and upgrade transparently on the next write; checkpoint metadata is never included in cross-machine sync bundles and never hashed into event chains.
3. **Hard Numeric Bounds (Preserved Unchanged):**
   - Maximum serialized event line: `65,536` bytes (`64 KiB`, read buffer cap `65,538` bytes).
   - Default log rotation: `5,242,880` bytes (`5 MiB`); maximum log rotation: `104,857,600` bytes (`100 MiB`).
   - Maximum branch metadata / config JSON: `65,536` bytes (`64 KiB`); maximum state snapshot JSON: `16,777,216` bytes (`16 MiB`).
   - Maximum fork ancestry depth: `64` levels.
   - Maximum `read_recent` / filtered tail limit: `1,000` events; maximum handoff tail limit: `100` events.
   - Maximum torn-tail quarantine copy: `1,048,576` bytes (`1 MiB`).
   - Default lock timeout: `5` seconds (configurable `1..=60` seconds).
4. **Checkpoint Preconditions:** An incremental scan may skip bytes before a checkpoint only when segment numbering is contiguous from segment `1` with zero symlinks, checkpoint tip sequence and hash match the state snapshot, active segment length is at least the checkpoint byte offset, and (when offset `> 0`) the byte immediately preceding the offset is a newline delimiter.
5. **Visited-Range Integrity:** Backward-scanned reads enforce symlink rejection, line caps, fork-depth caps, envelope validation, cryptographic event hash verification, intra-segment linkage, cross-segment seam linkage, and fork-anchor continuity on every visited segment.
6. **Scaling Regression Verification:** Automated multi-segment tests must prove linear `O(delta)` work per append across rotated segments and verify that backward scans skip unvisited historical segments while preserving exact parity with full-chain reads.

## 5. Failure & Edge-Case Policy

- **Missing, Stale, Out-of-Bounds, or Misaligned Checkpoint (including `v1.0–v2.4` upgrades):** Never panic or falsely halt; immediately fall back to a full local scan. On write transactions, persist a refreshed checkpoint if the full scan succeeds; on read-only/pinned loads, reconcile in memory without writing to disk.
- **Truncated Log (`state.last_seq` ahead of log or segment shorter than checkpoint offset):** Fallback full scan detects snapshot-ahead-of-log and fails closed with ledger corruption (persisting `halted = true` on write transactions).
- **Mid-Log Corruption vs. Trailing Torn Tail:** On write transactions, a trailing torn tail after valid delta events is quarantined, truncated, audited (`TornTailRecovered`), and checkpointed; any mid-log corruption or hash mismatch falls back to full scan, fails closed, and halts the branch. On non-strict reads (`load_state`, `read_recent`, `read_event`), a trailing torn tail on the newest segment is tolerated while mid-log corruption fails closed. On strict verification (`verify`, `unhalt`), any torn tail anywhere in ancestry fails closed.
- **Symlink / Non-Regular Segment or Fork Cycle / Depth `> 64`:** Fail closed with ledger corruption on both incremental and backward-scanned paths.
- **Config Mutated While Waiting for Lock:** Raw byte comparison under the lock detects the change and re-parses + re-validates configuration fresh under the lock; missing/invalid config fails closed with existing error semantics.
- **Read-Only / Pinned Historical Sessions:** Any write attempt fails closed with read-only error; checkpoint fallback never mutates archived or historical directories.

## 6. Open Risks / Deferred Decisions

- **In-Place Silent Historical Tampering:** Modifying bytes strictly before a valid checkpoint without altering segment length or count is not detected by routine appends or `load_state`; operators rely on `verify`, `audit`, `unhalt`, or `sync push` for full-history cryptographic audits (accepted trade-off).
- **Sub-Segment Seeking for Very Large Single Segments:** Backward scanning operates at segment granularity (default `5 MiB`), reading each visited segment forward once rather than reverse-seeking arbitrary UTF-8/JSONL byte offsets inside a single segment (`DEFERRED` unless segment sizes exceed `5 MiB` in practice).
- **Slice 45 Consolidation & `v2.5.0` Release Bump:** `DEFERRED` to Slice 45.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Tip checkpoint storage & trust model** | Additive plain-text tip checkpoint in `state.json` + O(1) newline boundary check + automatic full-scan fallback | (1) Separate binary index file (hurts plain-text Observability); (2) Periodic full-scan every `K` appends (unpredictable latency spikes) | In-place silent corruption of already-checkpointed historical bytes is deferred to `verify`, `audit`, `unhalt`, and `sync push`. |
| **Backward-segment verification scope** | Verify envelopes, hashes, and segment/fork seams across visited segments only (including write-tx `read_event` lookups) | (1) Always verify from genesis (defeats `O(K)` latency); (2) Backward scan on read-only queries only (leaves `O(N)` scans inside write transactions) | Unvisited older segments are not re-hashed during point or tail lookups; full-history checks remain in `verify`/`audit`/`unhalt`/`sync`. |
| **Post-lock configuration deduplication** | Drop unused config loads on non-config callers; compare locked raw bytes against pre-lock bytes before reusing parsed config | (1) `mtime`/`inode` metadata heuristic (non-portable on Windows NTFS and brittle on coarse filesystems); (2) Drop custom pre-lock `lock_timeout_secs` (breaks config behavior) | Still performs one small bounded raw file read (`<= 64 KiB`) under the lock, saving duplicate JSON parsing and policy validation rather than the syscall itself. |
| **Single-pass `verify` architecture** | Single shared workspace lock loading strict full chain + machine registry once, hashing each event once, then checking attestations in memory | Keeping two separate lock acquisitions and two full ledger reads | Adds one narrow verification read method to the outbound store port (with safe backward-compatible default for test doubles). |
| **`session new` without `--carry-open`** | Skip ancestor full-chain loading while still running incremental local branch verification and `halted` checks | Unconditionally reading and hashing all ancestor segments even when discarded | Corruptions strictly inside untouched ancestor branches of a forked source branch are not audited during a clean rollover without `--carry-open`. |
