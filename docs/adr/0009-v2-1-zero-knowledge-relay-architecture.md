# ADR-0009: v2.1 Zero-Knowledge Live Sync Relay Architecture — Zero-New-Crate Stdlib HTTP/SSE, Separated Root Authority & Crash-Safe Slot Storage

- **Status:** ACCEPTED (Extends ADR-001, ADR-002 & ADR-0008 for `v2.1`)
- **Date:** 2026-12-10
- **Related Docs:** `docs/BLUEPRINT.md`, `docs/adr/0008-v2-cross-machine-architecture.md`, `docs/briefs/26-v2-1-zero-knowledge-relay-sync.md`

## Context

`v2.0` (`ADR-0008`) shipped per-machine Ed25519 attestation, `EnvFingerprint`, E2EE `ARLOGBN2` bundles, immutable auto-fork sync planning, and daemonless Git orphan-ref sync. In `v2.1`, the solo developer wants near-real-time multi-machine convergence over a trusted private network (loopback, LAN, Tailscale/WireGuard, SSH tunnel) via a zero-knowledge relay (`arlog serve`) and a human-run foreground watcher (`arlog sync watch`), while keeping `arlog mcp` 100% offline and key-isolated.

Four concrete architectural constraints must be settled before implementing Slices 26–29:
1. **Zero Dependency Bloat & Offline Reproducibility (`Cargo.toml` is `spec-gated` per ADR-001):** Adding `tokio`, `axum`, `reqwest`, or `notify` would add dozens of transitive crates, expand binary size and attack surface, and complicate offline `--locked` builds for a private-network relay capped at `32` concurrent connections.
2. **Root Authority vs. Ordinary Enrolled Machine Separation:** Every enrolled workstation holds the workspace E2EE key (`workspaces/<ws>.json`) to seal/open `ARLOGBN2` bundles. If relay revocation were derived from that same E2EE key, a compromised laptop could revoke the operator's desktop on the relay.
3. **Zero-Knowledge Request & Bundle Verification Without Decryption:** The relay must reject unauthorized, replayed, non-monotonic, misattributed, or malformed uploads without ever holding the workspace E2EE key or reading plaintext events.
4. **Crash-Safe Atomic Replacement Across Snapshot + Metadata Files:** Updating a single `<machine_id>.arlog` file in place before updating `meta.json` would leave a crash window where `meta.json` points to the old `snapshot_seq`/`blake3` while the overwritten file holds new bytes.

## Decision

### 1. Zero-New-Crate Synchronous Relay Server, Client & Watcher (Extends ADR-001 & ADR-002)
- **`v2.1` adds zero new crates to `Cargo.toml`.** All existing constraints (`#![forbid(unsafe_code)]`, `panic = "unwind"`, static single binary, pure synchronous `src/core/`) remain intact.
- **Relay Server (`arlog serve`, Slice 27):** Isolated inbound adapter in `src/adapters/inbound/relay/` built on `std::net::TcpListener` / `TcpStream` with an atomic permit semaphore enforcing `MAX_RELAY_CONNS = 32`, `60s` socket read/write timeouts, strict HTTP/1.1 framing with pre-allocation `Content-Length <= 64 MiB` checks, and `parking_lot::{Mutex, Condvar}` fan-out for Server-Sent Events (`text/event-stream`) live peer notifications.
- **Relay Client (Slice 28):** Isolated outbound adapter in `src/adapters/outbound/relay/` built on `std::net::TcpStream::connect_timeout` with strict HTTP/1.1 client parsing (no redirects, bounded response reads, credential redaction) implementing `SyncTransport` plus root admin & SSE notification stream methods.
- **Foreground Watcher (`arlog sync watch`, Slice 29):** Cross-platform metadata-fingerprint poller (`250ms` scan interval over `.arlog/HEAD`, `.arlog/machines.json`, and active session/branch metadata/segments — immune to WSL2/NTFS `inotify` event drops) driving `2s` quiet / `10s` max coalescing debounce, brief-lock snapshot capture + lock-free upload, SSE live pull + `30s` fallback poll, per-peer quarantine on bad snapshots, and cooperative `Arc<AtomicBool>` shutdown with key zeroization.

### 2. Dedicated Workspace Root Ed25519 Authority
- Introduce a dedicated per-workspace **Root Ed25519 signing keypair** stored separately in the external keystore at `<keystore>/roots/<workspace_id>.json` (same owner-only permissions and optional Argon2id + XChaCha20-Poly1305 passphrase protection as workspace E2EE keys), exportable/importable via checksummed root tokens (`arlog-root-v2:` / `arlog-root-v2p:`).
- Ordinary enrolled workstations hold only `device.json` and `workspaces/<ws>.json` — **never** `roots/<ws>.json`. Only an operator machine holding/unlocking the root key can sign remote `enroll` and `revoke` admin mutations for the relay.
- One-time workspace bootstrap on the relay host (`arlog serve bootstrap --data-dir <DIR> --workspace-id <ID> --root-pubkey <B64URL>`) pins `root_public_key` in the relay's workspace metadata.

### 3. Domain-Separated Signed Relay Protocol & Monotonic Guards
- Every authenticated relay request signs a canonical length-prefixed message under domain `b"arlog-relay-req-v2.1\0"`:
  `domain || lp(method) || lp(path) || lp(actor_kind) || lp(workspace_id) || lp(machine_id) || lp(key_id) || lp(timestamp) || lp(seq) || lp(body_blake3_hex)`.
- **Replay window:** Relay rejects any request with `|server_now - timestamp| > 300s`.
- **Monotonicity:** Snapshot pushes require strictly increasing `snapshot_seq` per `(workspace, machine)`; root admin mutations require strictly increasing `admin_seq` per workspace.
- **Zero-knowledge bundle check:** Before accepting a push, the relay invokes `parse_sync_bundle_envelope` + outer Ed25519 bundle signature verification (zero decryption) to confirm `header.workspace_id`, `header.sender_machine_id`, `header.sender_key_id`, and valid sender signature match the authenticated slot.

### 4. Versioned Atomic Snapshot Storage (Zero Torn-State Window)
- Relay stores each accepted snapshot under `<relay_dir>/workspaces/<workspace_id>/snapshots/<machine_id>.<snapshot_seq>.arlog`.
- Commit order:
  1. Write new `<machine_id>.<new_seq>.arlog` via temp file -> `sync_all` -> atomic rename -> `sync_dir`. (Old `<old_seq>` file remains untouched.)
  2. Write `meta.json` (updating `snapshot_seq`, `blake3_hex`, `size_bytes`, `bundle_id`, `created_at`, `updated_at`) via temp file -> `sync_all` -> atomic rename -> `sync_dir`.
  3. Delete superseded `<machine_id>.<old_seq>.arlog` and `sync_dir`.
- On relay open/recovery, orphan `.arlog` files not referenced by `meta.json` are pruned automatically, ensuring crash at any point leaves either the prior or new verified snapshot 100% consistent with `meta.json`.
- A single-process `fs4` exclusive lock on `<relay_dir>/relay.lock` prevents concurrent `arlog serve` instances from racing on the same storage directory.

## Consequences

- **Zero New Dependencies:** `Cargo.toml` and `Cargo.lock` remain untouched; offline `--locked` builds, compile times, and binary portability stay identical to `v2.0`.
- **Strong Root Isolation:** Compromise of an enrolled workstation cannot revoke peer machines or enroll rogue keys on the relay.
- **Cost Accepted:** Hand-rolled bounded HTTP/1.1 + SSE parser/serializer covers strictly the relay's exact API surface (no general-purpose HTTP/2, chunked request uploads, or built-in TLS termination); operators exposing the relay outside a private LAN/Tailscale/SSH tunnel must front it with a reverse proxy or VPN tunnel.
