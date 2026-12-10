# Requirements Brief — `v2.1` Zero-Knowledge Live Sync Relay & Watcher

## 1. Problem & Success Criteria

In `v2.0`, switching workstations requires manual Git-ref or file-bundle sync, which adds friction during active cross-machine workflows and depends on a Git remote for primary transport. `v2.1` adds a standalone, zero-knowledge live sync relay (`arlog serve`) and a human-operated foreground watcher (`arlog sync watch`) on top of `v2.0`’s end-to-end encrypted snapshot and machine-attestation contracts, enabling near-real-time multi-machine ledger convergence over a trusted private network without exposing plaintext ledger data to the relay or weakening local offline MCP isolation.

Observable success criteria:
1. A developer can run `arlog serve` on a private-network host, bootstrap a workspace once on the relay host, and subsequently enroll or revoke machine public keys remotely using only the workspace recovery/root authority.
2. Any enrolled workstation can push and pull latest encrypted snapshots through the relay via Tier-2 CLI (`arlog sync push`, `arlog sync pull`, `arlog sync status`), including signed Tier-2 events (`approve`, `decide`, `unhalt`, `revoke`, `goal`) created on any enrolled machine’s local CLI.
3. Running `arlog sync watch` on enrolled workstations propagates local ledger updates and peer snapshots automatically via live relay notifications with periodic fallback polling, without blocking local agent writes or requiring Git remote pushes.
4. The relay never possesses workspace encryption keys, never reads plaintext ledger data, rejects unauthorized/replayed/non-monotonic requests, and commits snapshots atomically so crashes never corrupt stored state; existing `v1.0–v2.0` offline CLI, stdio MCP, and Git/file sync workflows continue working with zero regressions.

## 2. Explicit Non-Goals

- **Remote MCP Server / Client:** No network-exposed MCP endpoints in `v2.1`; AI agents continue operating strictly through local offline stdio MCP against local `.arlog/`.
- **Remote Proof Execution or Unauthenticated Tier-2 RPC:** Proofs continue executing locally against the real working tree, and Tier-2 decisions/approvals are created strictly on an enrolled machine’s local CLI and synced as signed encrypted ledger events.
- **Public-Internet Exposure Hardening:** Direct untrusted public-internet deployment (public TLS termination, multi-tenant DDoS defenses, public account management) is excluded; `v2.1` targets trusted private networks (loopback, LAN, Tailscale/WireGuard, SSH tunnel).
- **Workspace E2EE Key Rotation:** Re-wrapping or rotating the workspace encryption key across historical append-only ledger snapshots is excluded for its own focused release.
- **Native OS Keychain Integration:** External file-based keystore (`0600` outside `.arlog/`) remains the sole keystore mechanism.
- **Multi-User / Team RBAC:** `v2.1` remains strictly single-operator, multi-machine.
- **Historical Snapshot Retention on Relay:** The relay stores only the single latest verified snapshot per `(workspace, machine)`, not an archival history of past bundles.

## 3. Actors & Trust Model

- **Human Operator — Root / Recovery Authority (Tier-2 CLI):** Sole trusted authority for one-time relay workspace bootstrap on the relay host and for signing remote workspace admin mutations (enrolling new machine public keys and revoking compromised machines on the relay).
- **Enrolled Workstation (Tier-2 CLI & `arlog sync watch`):** Holds a distinct machine signing key and workspace E2EE key in its external keystore; authenticates relay requests with signed machine identity; can push only its own machine slot and pull/watch authorized peers within the workspace. Cannot enroll or revoke other machines on the relay.
- **Local AI Agent & Read-Only Auditor (Tier-1 Local Stdio MCP):** Strictly local and offline; zero access to network sync, relay credentials, or E2EE keys. Reads converged local `.arlog/` state seamlessly as the watcher or CLI applies verified peer snapshots.
- **Zero-Knowledge Relay (`arlog serve`):** Semi-trusted availability host on a private network, treated as **untrusted for confidentiality and ledger integrity**. Verifies request signatures, authorization, replay windows, and monotonic sequence counters against plaintext relay metadata, but stores and serves strictly opaque encrypted snapshots and can never read plaintext events or forge valid ledger signatures.
- **Private-Network Peers / Unauthorized LAN Hosts:** Treated as untrusted callers; any request lacking a valid enrolled machine signature (or root signature for admin actions) is rejected fail-closed.
- **Concurrency:** Local `.arlog/` writes remain serialized under exclusive workspace locks; `arlog sync watch` captures snapshots under brief lock acquisition and performs all network I/O lock-free; the relay handles up to `32` concurrent client connections safely with per-slot atomic snapshot replacement.

## 4. Core Invariants & Hard Bounds

1. **Zero-Knowledge Confidentiality:** The relay never receives, stores, or derives workspace E2EE keys and never inspects plaintext events, tasks, goals, proofs, or local `.arlog/config.json`.
2. **Offline MCP Isolation:** `arlog mcp` performs zero network I/O and never touches E2EE keys or relay state; live sync runs exclusively via explicit Tier-2 CLI commands or human-launched `arlog sync watch`.
3. **Root-Gated Relay Governance:** Machine enrollment and revocation on the relay require a valid signature from the workspace’s bootstrapped recovery/root authority and a strictly increasing per-workspace `admin_seq`; ordinary enrolled machines cannot revoke or enroll peers.
4. **Per-Machine Slot Isolation & Strict Monotonicity:** An enrolled machine may write only to its own `(workspace, machine)` slot, and every push must carry a strictly higher per-machine `snapshot_seq` than the slot’s currently stored value (never relying on wall-clock timestamps for ordering).
5. **Atomic Durable Relay Storage:** Every accepted snapshot write is staged to a temporary file, durably flushed to disk, atomically swapped into place, and parent-directory synced so power loss or crash never leaves a half-written or truncated snapshot.
6. **Hexagonal Purity & Compatibility:** All network server, relay client, and file-watcher machinery lives strictly outside core domain services; `v1.0–v2.0` ledgers, Git orphan-ref sync, and portable file-bundle sync remain 100% compatible.
7. **Hard Numeric Bounds:**
   - Maximum encrypted snapshot payload size: `64 MiB` (`67,108,864` bytes), enforced before full buffering or storage.
   - Maximum enrolled machines per workspace: `32`.
   - Maximum registered workspaces per relay: `64`.
   - Maximum concurrent client connections per relay: `32`.
   - Maximum request / transfer timeout: `60` seconds.
   - Default relay total storage quota: `2 GiB` (`2,147,483,648` bytes), operator-configurable.
   - Retained snapshots per `(workspace, machine)`: `1` (latest verified snapshot only).
   - Signed request replay clock-skew window: `±300` seconds.
   - Watcher local-write debounce: `2` seconds quiet window, `10` seconds maximum coalescing delay.
   - Watcher fallback poll interval: `30` seconds.
   - Existing `v1.x–v2.0` ledger, handoff, bundled skill (`<= 8 KiB`), CLI reference (`<= 16 KiB`), and MCP instruction (`<= 2 KiB`) bounds remain unchanged.

## 5. Failure & Edge-Case Policy

- **Relay unreachable, restarted, or network partition:** Local CLI and MCP operations continue 100% offline with zero disruption; `arlog sync watch` backs off and reconnects automatically, converging via idempotent push/pull and `30s` fallback polling once reachable.
- **Unauthenticated, unknown, or revoked caller:** Relay rejects the request fail-closed before reading or mutating any slot or returning workspace snapshot data.
- **Stale or replayed push (`snapshot_seq <= stored`) or stale admin mutation (`admin_seq <= stored`):** Relay rejects fail-closed with a conflict/replay error without modifying stored state.
- **Expired or future-skewed signed request (`|clock_skew| > 300s`):** Relay rejects fail-closed with an authentication/replay-window error.
- **Oversized upload (`> 64 MiB`), relay quota exceeded (`> configured cap`), or connection limit exceeded (`> 32`):** Relay aborts transfer immediately and rejects fail-closed without evicting or corrupting existing snapshots.
- **Crash or power loss mid-upload on relay:** Temporary staging artifact is discarded on restart; the previously committed verified snapshot remains intact and readable.
- **Untrusted, revoked, or tampered peer snapshot received during `arlog sync watch`:** Watcher fails closed for that peer—never mutating local `.arlog/`—quarantines/skips that peer’s bad snapshot while emitting a prominent security error, and continues syncing healthy enrolled peers.
- **Concurrent offline edits across machines:** Existing `v2.0` deterministic sync semantics apply unchanged—linear chains fast-forward cleanly, and divergent local tails auto-fork onto immutable machine-scoped branches without rewriting hashes or signatures.
- **Passphrase-locked keystore during `arlog sync watch`:** Human unlocks once at watcher startup; sensitive key material stays zeroized in memory on clean exit or termination signal, and is never persisted unlocked to disk.

## 6. Open Risks / Deferred Decisions

- **Live Remote MCP Adapter (`DEFERRED` to `v2.2+`):** Direct network MCP for cloud/thin agents (explicitly separated from the zero-knowledge relay model) is deferred until real-world need justifies a plaintext server trust boundary.
- **Public-Internet TLS / mTLS & Reverse-Proxy Hardening (`DEFERRED`):** Operators exposing the relay beyond a private overlay must place it behind their own private tunnel or TLS terminator; native built-in public TLS/ACME is deferred.
- **Workspace E2EE Key Rotation & Epoch Re-Wrapping (`DEFERRED`):** Deferred to a dedicated security release.
- **Native OS Keychain Integration (`DEFERRED`):** File-based external keystore remains sufficient for `v2.1`.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| `v2.1` server model | Pure Zero-Knowledge Sync Relay (`arlog serve`) with local stdio MCP only | Trusted plaintext server hosting Remote MCP; remote proof execution | Remote/cloud agents cannot connect directly to `arlog serve` without a locally synced `.arlog/` copy |
| Live sync trigger | Explicit Tier-2 CLI sync + human-run `arlog sync watch` (keeping MCP 100% offline) | Implicit auto-push hooks inside MCP/CLI mutations | Developer must start `arlog sync watch` (or run manual push/pull) on each active workstation for real-time convergence |
| Relay trust bootstrap & revocation | One-time local bootstrap on relay host + root-signed remote enroll/revoke | Strictly local relay CLI for every change; allowing any enrolled machine to revoke peers | Requires guarding the workspace recovery/root authority for enroll/revoke operations and tracking monotonic `admin_seq` on the relay |
| Monotonicity & replay guard | Strict per-machine `snapshot_seq` + per-workspace `admin_seq` + `±300s` request timestamp window | Wall-clock snapshot ordering; unauthenticated LAN requests | Requires persisting small monotonic sequence counters per machine/workspace and keeping workstation clocks within 5 minutes |
| Watcher peer-error isolation | Quarantine/skip bad peer snapshot with loud security error; keep syncing healthy peers | Halt entire watcher process immediately on any single bad peer | Operator must notice and investigate the quarantined peer alert rather than having the watcher exit loudly on first failure |
| Relay snapshot retention | Store only latest verified snapshot per `(workspace, machine)` | Retain historical snapshot archive on relay | Relay cannot serve older point-in-time bundles; historical recovery relies on local `.arlog/` sessions or Git/file backups |
| Network exposure & scope cuts | Trusted private network first; defer key rotation, OS keychain, and multi-user RBAC | Public-internet hardened multi-tenant server in `v2.1` | Not directly safe to expose raw on the public internet without a private overlay/tunnel (Tailscale/WireGuard/SSH) |
