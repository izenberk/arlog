# Requirements Brief: 03 — FileStore, WAL Locking, Rotation & Crash Recovery

**Status:** LOCKED  
**Slice:** `03-filestore-wal-recovery`  
**Architecture Reference:** `docs/BLUEPRINT.md`

---

## 1. Problem & Success Criteria

Implement the durable local filesystem storage adapter backing the ledger and materialized state snapshots with cross-process locking, crash-safe atomic updates, unlimited-retention log rotation, copy-on-write branch forks, and Split Crash Recovery. Success is observable when concurrent processes writing simultaneously never interleave JSON lines, never duplicate or skip sequence numbers, recover cleanly from torn tail fragments with an audit record, strictly halt on mid-log corruption or hash mismatch, and reconcile dual-write drift without mutating disk on read-only queries.

## 2. Explicit Non-Goals

- Command business rules (proof-gating, A2H authorization gates, SAE policy enforcement) — deferred to Slice `05`.
- OS proof command execution and sandboxing — deferred to Slice `04`.
- Markdown/handoff/dashboard rendering — deferred to Slice `06`.
- CLI commands and MCP JSON-RPC transport — deferred to Slices `07`–`08`.
- Networking, remote sync, or cross-machine replication — excluded from v1.0.

## 3. Actors & Trust Model

- **Concurrent Local Processes (Untrusted Timing / Crash-Prone):** Multiple local CLI invocations and long-lived MCP processes accessing the same `.arlog/` workspace concurrently, potentially killed mid-write (`SIGKILL` / power loss) at any byte boundary.
- **On-Disk Ledger & Snapshot Files (Tamper-Suspect):** Treated as potentially corrupted, truncated, or externally tampered with; every read and recovery validates bounds, schema version, sequence continuity, and cryptographic hash links before trusting state.
- **Branch & Session Names (Untrusted External Inputs):** Must pass strict identifier and path-traversal validation before constructing any filesystem path.

## 4. Core Invariants & Hard Bounds

1. **Single Workspace-Wide Transactional Lock:** One workspace lock file coordinates all cross-process access (`LOCK_EX` for writes, `LOCK_SH` for reads) with a `5-second` fail-fast timeout and automatic drop-time release under stack unwinding.
2. **Full-Transaction Durability:** Write transactions append validated single-line records to the active branch segment, flush data to disk (`fdatasync`), atomically replace derived snapshots via temporary file + full sync + rename, and sync parent directories on file creation, rotation, and rename.
3. **Log Rotation & Unlimited Retention:** Before appending a record that would push a non-empty segment past the configured rotation threshold (default `5 MB`), rotate to the next numerically ordered segment while retaining all prior segments indefinitely for full-history verification.
4. **Copy-on-Write Branch Isolation:** Each session starts at sequence `1` anchored to genesis. Forking at sequence `N` creates an isolated branch directory containing fork metadata, an independent state snapshot anchored to the parent hash at `N`, and delta log segments starting at `N + 1`. Full history reads and chain verification walk parent ancestry back to genesis.
5. **Split Crash Recovery (Write Path Only):**
   - **Torn Tail:** When the final line of the active segment is incomplete or invalid JSON, copy up to `1 MB` of the torn fragment into the quarantine directory, truncate the segment to the last valid newline, and immediately chain and persist a torn-tail-recovered security audit event before accepting the caller's write.
   - **Mid-Log Corruption or Hash Mismatch:** Immediately mark the affected branch halted and reject all further writes on that branch until human remediation (strict halt).
   - **Dual-Write Drift:** When the append-only log contains valid events ahead of the snapshot, replay those excess events under the exclusive write lock using the deterministic core state reducer and atomically update the snapshot before accepting new writes.
6. **Strictly Non-Mutating Shared Reads:** Shared read operations never modify, truncate, or quarantine disk files; when clean dual-write drift exists, reads overlay the unapplied clean events in memory and ignore any incomplete tail fragment so read-only forensics remain safe.
7. **Hard Bounds:**
   - Exclusive and shared lock wait timeout: `5 seconds` (configurable `1..=60` seconds).
   - Maximum single serialized event line read into memory: `64 KB` (`65,536` bytes + newline terminator).
   - Default log segment rotation threshold: `5 MB` (`5,242,880` bytes; max `100 MB`).
   - Maximum bytes copied per quarantined torn-tail fragment: `1 MB` (`1,048,576` bytes).
   - Maximum fork ancestry chain depth: `64` nested parent branches (guards against cyclic metadata).
   - Quarantine retention count: unlimited (consistent with unlimited log retention).

## 5. Failure & Edge-Case Policy

- **Lock Contention Beyond Timeout:** Fail fast with a lock-timeout error; never leave partial files or held locks.
- **Workspace Already / Not Initialized:** Initialization fails closed if `.arlog/` already exists; operations before initialization fail with not-initialized error.
- **Malformed Mid-Log Line, Sequence Gap, or Hash Mismatch:** Fail closed with corrupt-ledger or hash-chain-mismatch error; on write transactions, persist branch halted status and block further writes on that branch.
- **Oversized Unterminated Tail (> 64 KB without newline):** Treat as a torn tail; quarantine at most `1 MB` without loading the entire corrupt tail into RAM, truncate back to the last valid newline, and emit the recovery audit event.
- **Cyclic or Missing Fork Parent Metadata:** Reject with corrupt-ledger error once ancestry depth exceeds `64` or parent anchor hash mismatches.
- **Invalid or Path-Traversal Branch Name:** Reject before touching the filesystem.

## 6. Open Risks / Deferred Decisions

- Operating-system-specific `fsync` guarantees on virtualized/NTFS mounts (e.g., WSL `/mnt/c`) — hardware/host OS dependent; code executes standard POSIX sync calls and checks errors cleanly.
- Human CLI remediation command to un-halt a corrupted branch — `DEFERRED` to Slice `07`.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| **Lock Granularity** | Single workspace-wide lock file for all branches | Per-branch locks + separate workspace lock | Cross-branch writes serialize briefly, eliminating multi-lock deadlock classes |
| **Directory Sync & Recovery Audit** | Sync parent directories on create/rotate/rename; persist torn-tail recovery audit immediately inside recovery | Data-only sync; defer recovery audit to caller | Extra directory sync syscall latency on metadata transitions |
| **Read-Path Drift / Torn Tail** | Non-mutating shared reads (in-memory overlay of clean drift, ignore torn tail) | Upgrade reads to exclusive lock and repair disk | Repeated reads before the next write re-apply drifted tail events in memory |
| **Forked Branch Log Storage** | Copy-on-write delta logs (`seq >= fork_seq + 1`) + parent ancestry resolution | Duplicate all parent events (`1..=fork_seq`) on fork | Full verification and replay must walk parent branch segments |
| **Quarantine Fragment Cap** | Cap each quarantined torn-tail copy at `1 MB` | Unbounded copy of entire corrupt tail | Bytes beyond `1 MB` in a pathological corrupt tail are truncated during quarantine |
