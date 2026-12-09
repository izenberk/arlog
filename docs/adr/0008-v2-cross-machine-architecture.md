# ADR-0008: v2.x Cross-Machine Architecture — Pure-Rust E2EE, Ed25519 Attestation & Daemonless Git-Ref Sync

- **Status:** ACCEPTED (Extends ADR-001 & ADR-002 for `v2.0`; supersedes local-only v1.0 non-goals in `BLUEPRINT.md §1.1`)
- **Date:** 2026-12-09
- **Related Docs:** `docs/BLUEPRINT.md` (§1.1, §2, §3, §10, §14.3), `docs/adr/0007-v1-4-back-to-core.md`, `docs/briefs/22-v2-0-cross-machine-sync.md`

## Context

With `v1.4.1` ("Back to Core", `ADR-0007`) delivering a clean 2-seat local execution ledger, Context Bus, and single-writer claims, `arlog` is moving to **`v2.x` (Cross-Machine Execution Ledger)**.

The primary workflow for `v2.0` is a solo developer switching across personal workstations (Desktop ↔ Laptop ↔ Remote Devbox) without operating an always-on server, while preserving a clean upgrade path to **`v2.1` (Live Server & Remote MCP Adapter, `arlog serve`)**.

Three concrete architectural constraints require explicit ADR decisions before implementing `v2.0` Slices 22–25:
1. **Cryptographic Crate Allowlist (`Cargo.toml` is `spec-gated` per ADR-001):** `v1.x` depends only on `blake3` for hashing. `v2.0` requires asymmetric per-machine signing, authenticated E2EE payload encryption, passphrase KDF, CSPRNG, and compact key/signature encoding—all while preserving `#![forbid(unsafe_code)]`, `panic = "unwind"`, zero OpenSSL, and static MUSL single-binary portability (Pillar 5).
2. **Synchronous Core & Deferred Async Runtime (ADR-002):** `v2.0` syncs via Git orphan refs (`refs/arlog/*`) and encrypted file bundles (`export`/`import`) without a persistent network daemon. Pulling `tokio` into `v2.0` prematurely would bloat the binary and complicate testing without benefit.
3. **Immutable BLAKE3 Chain Preservation Under Auto-Fork:** `Blake3Hasher` hashes `event.branch`, and `filestore/recovery.rs` enforces `ev.branch == meta.branch`. Relocating an offline local divergent tail from `main` to an auto-forked branch (e.g., `main--div-<machine>-<seq>`) would either rewrite immutable hashes/signatures (forbidden) or fail recovery verification unless `BranchMeta` explicitly records the original branch and relocation sequence boundary.

## Decision

### 1. Phased `v2.0` (Sync/Daemonless) → `v2.1` (Isolated Async Server)
- **`v2.0` remains 100% synchronous and daemonless** (extending ADR-002): zero `tokio` or HTTP server dependencies in `v2.0`. Sync runs via bounded `git` subprocess plumbing (`refs/arlog/<workspace_id>/machines/<machine_id>`) and portable encrypted files.
- **`v2.1` (`arlog serve`)** will be authorized under a future `ADR-0009` as an isolated async adapter outside `src/core/`, reusing `v2.0`'s exact `EventAttestation`, `EnvFingerprint`, E2EE bundle format, and pure `SyncPlanner`.

### 2. Approved Pure-Rust `v2.0` Cryptographic Crate Allowlist (Extends ADR-001)
Authorize the following audited, pure-Rust, zero-OpenSSL crates in `Cargo.toml` across Slices 22–25:

| Category | Crate | Engineering Rationale |
| :--- | :--- | :--- |
| **Asymmetric Signing** | `ed25519-dalek` (`zeroize` feature) | Deterministic 64-byte Ed25519 signatures and 32-byte keys for per-machine event & bundle attestation; pure Rust, MUSL-static friendly. |
| **Authenticated E2EE** | `chacha20poly1305` | `XChaCha20Poly1305` AEAD with 192-bit random nonces (eliminating cross-machine stateless nonce-reuse risk) and AAD header binding; fast without AES-NI. |
| **Passphrase KDF** | `argon2` | Memory-hard Argon2id derivation for recovery passphrases and optional passphrase-locked local keystores; complements existing `blake3::derive_key` for fast per-bundle subkeys. |
| **OS Entropy** | `getrandom` | Minimal direct OS CSPRNG access for key generation, salts, and nonces without OpenSSL. |
| **Key/Sig Encoding** | `base64` | Compact, unambiguous URL-safe no-pad encoding for public keys, signatures, ciphertext payloads, and recovery tokens. |

### 3. Additive Hash-Chain & Domain-Separated Cryptographic Contracts
- **100% `v1.0–v1.4` BLAKE3 Compatibility:** Additive optional fields on `Event` (`machine_id`, `attestation`) and `EventDetail::Proof` (`env_fingerprint`) use `#[serde(default, skip_serializing_if = "Option::is_none")]`. `Blake3Hasher` appends `b"machine_id\0"` + length-prefixed bytes only when `event.machine_id` is `Some(_)`; `attestation` is excluded from `event.hash` and instead signs the finalized hash using domain separator `b"arlog-event-sig-v2\0"`.
- **Bundle E2EE & Signing:** Encrypted bundles derive a fresh per-bundle symmetric key via `blake3::derive_key("arlog-bundle-key-v2", master_key || kdf_salt)`, encrypt with `XChaCha20Poly1305` binding canonical header bytes as AAD, and sign `b"arlog-bundle-v2\0" || aad_hash || BLAKE3(ciphertext)` with the sender machine's Ed25519 key.
- **Hexagonal Purity:** All crypto, keystore, environment probing, and Git ref transport live strictly in `src/adapters/outbound/` behind pure traits in `src/core/ports/outbound.rs`.

### 4. Immutable Auto-Fork Relocation Metadata & Per-Machine Git Refs
- Extend `BranchMeta` with optional additive fields `relocated_from_branch: Option<String>` and `relocated_through_seq: Option<u64>`. When present, chain recovery verifies `ev.branch == relocated_from_branch` for `seq <= relocated_through_seq` and `ev.branch == meta.branch` thereafter—preserving original BLAKE3 hashes and Ed25519 signatures bit-for-bit without history rewriting.
- Auto-forked branch names use safe ASCII `[A-Za-z0-9._-]` (`<branch>--div-<machine_short>-<fork_seq>`, clamped `<= 64` bytes with numeric collision suffix), respecting existing `validate_branch_name` rules.
- Git ref transport publishes each machine's latest encrypted snapshot under its own ref (`refs/arlog/<workspace_id>/machines/<machine_id>`) so concurrent pushes from different machines never suffer remote non-fast-forward contention.

### 5. Security Boundaries
- Keystore lives strictly outside the repository and `.arlog/` (owner-only permissions; fail closed if configured inside workspace).
- `.arlog/config.json` (proof allowlists and local settings) is strictly machine-local and never synced.
- `arlog sync *`, `arlog machine *`, and `arlog key *` are strictly Tier-2 `HumanCli` only; MCP stays 100% local/offline.

## Consequences

- **Small, Portable Binary Retained:** Adding 5 pure-Rust crates keeps `arlog` single-binary, zero-OpenSSL, `#![forbid(unsafe_code)]`, and free of async runtime overhead throughout `v2.0`.
- **Clean `v2.1` Runway:** When `arlog serve` ships in `v2.1`, it reuses every `v2.0` cryptographic envelope, machine registry, and sync planner without schema churn.
- **Cost Accepted:** Five additional Cargo dependencies increase compile time and binary size modestly (~300–500 KiB stripped), and recovery/key verification logic adds new attack surface requiring dedicated adversarial red-team testing on every `v2.0` slice.
