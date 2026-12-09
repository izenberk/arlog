# Requirements Brief — `v2.0` Cross-Machine Sync, E2EE & Proof Attestation (Slices 22–25)

## 1. Problem & Success Criteria

A solo developer working across multiple machines (Desktop, Laptop, Remote Devbox) currently loses `arlog` execution context when switching workstations because `.arlog/` is strictly local-only. `v2.0` extends the lean `v1.4.1` 2-seat core (Human Tier-2 Gatekeeper + Local Agent Driver) with daemonless, offline-first, end-to-end encrypted cross-machine synchronization while preserving 100% local-first operation, hexagonal purity, and cryptographic tamper-evidence.

Observable success criteria:
1. Each enrolled machine owns a distinct cryptographic identity stored outside `.arlog/` and the repository, signs locally produced events and OS-verified proofs, and records a compact environment fingerprint (OS, architecture, toolchain summary) on proofs.
2. Switching machines syncs sessions, branches, events, and trusted machine public keys over untrusted transports (primary: Git orphan refs; fallback: portable encrypted bundle files) using authenticated end-to-end encryption so remote storage sees only unreadable ciphertext.
3. Linear remote updates fast-forward cleanly; concurrent offline divergence on the same branch automatically isolates the local divergent tail onto a deterministic machine-scoped fork branch without rewriting immutable hashes or signatures.
4. Remote attested green proofs are accepted by default on matching clean Git commits while surfacing cross-environment mismatches clearly in dashboards and audit digests, and existing `v1.0–v1.4` ledgers verify identically with zero regressions.

## 2. Explicit Non-Goals

- Always-on network server, background sync daemon, or live Remote MCP Server/Client (deferred to `v2.1` on top of the `v2.0` signed/encrypted contracts).
- Multi-developer team collaboration, role-based access control, or multi-tenant workspace permissions.
- Syncing `.arlog/config.json` (proof allowlists, proof suites, local timezone, and local verification toggles remain strictly machine-local).
- Granting Tier-1 AI Agents (via MCP) network sync, key management, or machine enrollment/revocation authority.
- Rewriting historical event hashes/signatures during divergence reconciliation or merging conflicting branch timelines into a single synthetic linear chain.

## 3. Actors & Trust Model

- **Human Operator (Tier-2, Local CLI Only):** Sole trusted authority for machine initialization, recovery-key export/import, machine trust/revocation, sync configuration, and push/pull/export/import operations. Operates across multiple personal machines.
- **Local AI Agent (Tier-1, Local MCP Stdio):** Untrusted/scoped local caller operating strictly offline against the local `.arlog/` ledger. Has zero access to private signing keys, E2EE workspace keys, or network sync commands; can inspect synced task context, cross-machine claim ownership, and audit risk flags.
- **Read-Only Reviewer / Auditor (Local MCP `--read-only`):** Inspects synced chains, cryptographic attestation status, and cross-environment proof warnings with zero mutation surface.
- **Sync Transport / Remote Host (Untrusted / Zero-Knowledge):** Treated as potentially hostile or compromised (public/third-party Git remote, cloud drive, USB transfer). Must never learn plaintext ledger contents, forge events, inject allowlist rules, or silently corrupt local state.
- **Concurrency:** Local writes remain serialized under exclusive file locking; cross-machine concurrency is offline-first with per-machine push namespaces and active single-writer task claims remaining locked across machines until explicitly released or reclaimed.

## 4. Core Invariants & Hard Bounds

1. **Zero Secret Leakage into Workspace:** Private signing keys and workspace E2EE keys MUST live strictly in a user-local external keystore (protected with restrictive owner-only permissions) and NEVER inside `.arlog/` or the project repository. Sensitive plaintext and key buffers are zeroized in RAM immediately after use.
2. **Local Allowlist Isolation:** `.arlog/config.json` is never exported by or overwritten during sync; remote bundles cannot add proof commands or weaken local verification policies.
3. **Immutable Chain & Backward Compatibility:** Existing `v1.0–v1.4` unsigned ledgers verify identically. Auto-forked divergent local tails preserve original immutable hashes and signatures without rewriting history.
4. **Cross-Machine Single-Writer Claims:** Active claims carry machine provenance and remain enforced after pull/import until released by the holder or explicitly reclaimed with a reason.
5. **Cross-Machine Proof Trust-but-Verify:** Remote attested green proofs are accepted for task completion by default when signature verification passes and the local Git commit matches with a clean working tree, while raising a visible cross-environment mismatch warning if the OS/architecture/toolchain differs (with an opt-in local setting to require local re-proof).
6. **Hard Numeric Bounds:**
   - Maximum encrypted sync bundle / transfer payload: `64 MiB` (`67,108,864` bytes), checked before decompression or decryption into memory.
   - Maximum sync transport timeout: `60` seconds.
   - Maximum enrolled machines per workspace: `32`.
   - Maximum machine identifier length: `64` bytes (safe portable ASCII path segment).
   - Maximum proof environment fingerprint size: `512` bytes (within the existing `64 KiB` single-event ceiling).
   - Maximum auto-forked branch name length: `64` bytes (preserving existing branch-name bounds).
   - Existing `v1.x` bounds (event size, proof output, handoff caps, bundled skill `<= 8 KiB` / CLI ref `<= 16 KiB` / MCP instructions `<= 2 KiB`) remain unchanged.

## 5. Failure & Edge-Case Policy

- **Decryption failure, wrong key, or tampered ciphertext/header:** Fail closed before touching `.arlog/`; emit actionable security error with zero partial writes.
- **Untrusted, unknown, or revoked machine signature (on bundle or event):** Fail closed on sync import/pull without mutating local ledger; surface critical audit flag if encountered during local verification/audit.
- **Oversized remote payload (`> 64 MiB`) or transport timeout (`> 60s`):** Abort transfer immediately and fail closed without altering local state.
- **Crash or power loss mid-sync:** Because sync applies via staged verification and atomic swap under exclusive workspace lock, an interrupted sync leaves the previous local `.arlog/` state 100% intact and verifiable.
- **Repeated offline divergence on the same branch:** Auto-fork assigns deterministic, collision-free branch names bounded to `64` bytes; if a prior fork name exists, append a numeric suffix without overwriting prior forks.
- **Remote proof on dirty working tree or mismatched Git commit:** Reject completion with existing stale-proof failure; never accept unattested remote proof claims.
- **Keystore path accidentally inside repository or `.arlog/`:** Fail closed immediately and refuse to create or read key material inside any tracked or workspace-local path.
- **Monotonic machine revocation:** Once a machine is revoked, pulling an older remote bundle must never silently re-trust that machine.

## 6. Open Risks / Deferred Decisions

- **Live Server & Remote MCP (`DEFERRED` to `v2.1`):** Isolated always-on server adapter, remote MCP streaming, and remote human Tier-2 approval over the network are deferred until `v2.0` sync and attestation contracts are dogfooded.
- **Workspace E2EE Key Rotation & Re-Encryption (`DEFERRED` to `v2.1+`):** Rotating the workspace master key after a device loss (re-encrypting historical remote bundles) is deferred; `v2.0` supports immediate machine signing-key revocation and fresh session rollover.
- **OS Keychain Native Integration (`DEFERRED`):** `v2.0` uses a restrictive file-based external keystore (with optional passphrase encryption); native macOS Keychain / Windows Credential Manager / Linux Secret Service backends may be added later behind the same keystore port.

## 7. Settled Trade-Off Decisions

| Decision | Chosen Option | Rejected Alternative(s) | Cost Accepted |
| :--- | :--- | :--- | :--- |
| `v2.x` topology & phasing | Phased: `v2.0` daemonless offline-first sync + attestation → `v2.1` live server/Remote MCP | Always-on central server from day 1; daemonless-only with no server path | Solo devs run an explicit sync command (or hook) when switching machines until `v2.1` ships |
| Sync transport | Primary Git orphan refs + portable encrypted file bundle fallback | Dedicated external sync folder / SSH-only; bespoke cloud relay | Primary transport requires local Git CLI and a Git remote, though file bundles cover non-Git workspaces |
| Payload privacy | Full E2EE authenticated encryption in `v2.0` | Transport-only TLS/SSH with plaintext remote storage | Requires one-time recovery-key/passphrase bootstrap onto each new machine and careful key hygiene |
| Keystore UX vs. hygiene | User-local external keystore outside `.arlog/` (optional passphrase lock) | Store keys inside `.arlog/`; prompt passphrase on every single sync | Local OS account compromise can access unlocked local keys unless the user enables passphrase locking |
| Sync & key authority | Strictly Tier-2 Human CLI only; MCP stays 100% local/offline | Allow Tier-1 MCP agents to trigger network sync or read key metadata | Agents cannot self-sync across machines and must escalate to the human to run sync |
| Offline branch divergence | Fast-forward linear chains; auto-fork local divergent tail onto a machine-scoped branch | Rewrite/rebase hashes; force manual conflict resolution; mandatory branch-per-machine | Concurrent offline edits create extra fork branches that the human reviews or archives manually |
| Cross-machine proof trust | Accept attested green proof by default on matching clean Git commit + record environment fingerprint + surface mismatch flag | Always force local re-verification on every machine; ignore environment differences silently | Cross-OS/toolchain regressions could slip past completion unless the human acts on the mismatch warning or enables strict local re-proof |
| Config & allowlist sync | Keep `.arlog/config.json` strictly machine-local (never synced) | Sync allowlists and proof suites across machines | Human configures machine-specific allowlist commands once per workstation in exchange for preventing remote allowlist poisoning |
