# Technical Specification — Slice 22: Machine Identity, Keystore & Signed Event Attestation

## 1. Metadata & Ownership Mode

- **Slice:** `22-machine-identity-attestation` (`v2.0` Phase 1/4)
- **Status:** `LOCKED` (approved under user full-auto authorization)
- **Owner Mode:** `agent-delegated`
- **Linked Brief / ADR:** `docs/briefs/22-v2-0-cross-machine-sync.md`, `docs/adr/0008-v2-cross-machine-architecture.md`
- **Target Paths:**
  - Create: `src/core/domain/machine.rs`, `src/adapters/outbound/crypto/mod.rs`, `src/adapters/outbound/crypto/attestation.rs`, `src/adapters/outbound/crypto/keystore.rs`, `src/adapters/inbound/cli/machine.rs`, `tests/v2_machine_attestation.rs`
  - Modify: `Cargo.toml`, `Cargo.lock`, `src/error.rs`, `src/core/domain/{mod,bounds,event,state,reducer}.rs`, `src/core/ports/outbound.rs`, `src/core/services/{command,replay,diagnostics/audit}.rs`, `src/adapters/outbound/{mod,hasher,filestore/mod,projector/{dashboard,handoff,markdown,task_handoff}}.rs`, `src/adapters/inbound/cli/{mod,args,handlers,workspace}.rs`
  - Read-Only (DO NOT TOUCH): `docs/BLUEPRINT.md`, `AGENTS.md`

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Add `ADR-0008`-approved pure-Rust crypto crates (`ed25519-dalek`, `chacha20poly1305`, `argon2`, `getrandom`, `base64`) to `Cargo.toml`.
  2. External user-local keystore (`$ARLOG_KEYSTORE_DIR` or `~/.config/arlog/keystore/`) with `0700`/`0600` Unix permissions, split `0600` Ed25519 device signing key vs. optionally passphrase-locked (`Argon2id` + `XChaCha20-Poly1305`) workspace E2EE master key, and hard guardrail refusing any path inside workspace or `.arlog/`.
  3. Public-only workspace machine registry `.arlog/machines.json` carrying `workspace_id` (ULID) and enrolled/revoked machine public keys (max `32`), leaving `.arlog/HEAD` untouched.
  4. Additive `Event.machine_id`, `Event.attestation`, and `TaskClaim.machine_id` fields preserving 100% `v1.0–v1.4` BLAKE3 compatibility; opportunistic opt-in signing when workspace is enrolled (fail-closed if enrolled and local signing key missing/revoked).
  5. Checksummed workspace recovery token export/import (`arlog-rec-v2:<b64>` and passphrase-wrapped `arlog-rec-v2p:<b64>`).
  6. Tier-2 `HumanCli` subcommands: `arlog machine {init,list,trust,revoke}` and `arlog key {export-recovery,import-recovery}`, plus signature verification in `arlog verify` and `AuditDigest` (`UntrustedMachineSignature`).
- **Non-Goals:** Proof environment fingerprinting (`Slice 23`), E2EE bundle export/import and auto-fork sync engine (`Slice 24`), Git orphan ref transport (`Slice 25`), live server / Remote MCP (`v2.1`), OS native keychains.

## 3. Public Contracts & Constants

### 3.1 Bounds (`src/core/domain/bounds.rs`)
- `MAX_ENROLLED_MACHINES: usize = 32`
- `MAX_MACHINE_ID_BYTES: usize = 64` (ASCII `[A-Za-z0-9._-]`, same path-segment rules as branch names)
- `MAX_MACHINE_LABEL_BYTES: usize = 128`
- `KEY_ID_HEX_LEN: usize = 16` (first 8 bytes of `BLAKE3(pubkey_32B)` as 16 lowercase hex chars)
- `ED25519_PUBKEY_BYTES: usize = 32`; `ED25519_SIG_BYTES: usize = 64`; `WORKSPACE_KEY_BYTES: usize = 32`
- `MAX_MACHINES_JSON_BYTES: u64 = 65_536`; `MAX_KEYSTORE_FILE_BYTES: u64 = 16_384`
- `MAX_RECOVERY_TOKEN_BYTES: usize = 512`
- `MAX_ENV_FINGERPRINT_BYTES: usize = 512`; `MAX_SYNC_BUNDLE_BYTES: usize = 64 * 1024 * 1024`; `DEFAULT_SYNC_TIMEOUT_SECS: u64 = 60`

### 3.2 Domain Types (`src/core/domain/{event,machine,state}.rs`)
- `EventAttestation { alg: String ("ed25519"), key_id: String (16 hex), signature: String (base64url-nopad 64B) }`
- Additive on `Event`: `machine_id: Option<String>`, `attestation: Option<EventAttestation>` (`skip_serializing_if = "Option::is_none"`).
- Additive on `TaskClaim`: `machine_id: Option<String>` (`skip_serializing_if = "Option::is_none"`).
- `MachineRecord { machine_id: String, key_id: String, public_key: String (b64url 32B), label: Option<String>, enrolled_at: String, revoked_at: Option<String>, revoke_reason: Option<String> }`
- `MachineRegistry { schema_version: u16 (1), workspace_id: String (ULID), machines: BTreeMap<String, MachineRecord> }` persisted at `.arlog/machines.json`.

### 3.3 Outbound Ports (`src/core/ports/outbound.rs`)
- `pub trait EventSigner`:
  - `fn machine_id(&self) -> Option<&str>;`
  - `fn sign_event(&self, event: &Event) -> Result<Option<EventAttestation>, ArlogError>;`
  - Default `NoopEventSigner` returns `None` / `Ok(None)`.
- `pub trait SignatureVerifier`:
  - `fn verify_event_attestation(&self, event: &Event, registry: &MachineRegistry) -> Result<AttestationStatus, ArlogError>;`
  - `AttestationStatus`: `UnsignedLegacy`, `Verified { machine_id: String, key_id: String }`, `Invalid { reason: String }`, `UntrustedMachine { machine_id: String }`, `RevokedMachine { machine_id: String }`.

### 3.4 Errors (`src/error.rs`)
Add explicit typed variants:
- `KeystoreSecurityViolation { reason: String }` (e.g., keystore path inside workspace/`.arlog/`, insecure perms)
- `MachineNotInitialized` / `MachineAlreadyRevoked { machine_id: String }` / `MachineNotFound { machine_id: String }` / `MachineLimitExceeded { max: usize }`
- `SignatureVerificationFailed { seq: Option<u64>, machine_id: String, reason: String }`
- `KeystoreCryptoError { context: &'static str, reason: String }`
- `InvalidRecoveryToken { reason: &'static str }`

## 4. Data Layout / Execution Mechanics

1. **Additive BLAKE3 Hashing (`src/adapters/outbound/hasher.rs`):**
   - After optional `model_id`, if `event.machine_id` is `Some(mid)`: `hasher.update(b"machine_id\0"); feed_len_prefixed(&mut hasher, mid.as_bytes());`.
   - `event.attestation` is NOT part of `event.hash`.
2. **Ed25519 Event Signing Message (`src/adapters/outbound/crypto/attestation.rs`):**
   - Canonical signing transcript: `b"arlog-event-sig-v2\0" || len_le64(event.hash) || event.hash || len_le64(machine_id) || machine_id || len_le64(key_id) || key_id`.
   - Validation invariant: if `attestation.is_some()`, `machine_id` MUST be `Some(_)`; `alg == "ed25519"`; `key_id` is 16 lowercase hex chars; `signature` decodes to exactly 64 bytes.
3. **External Keystore Layout (`<keystore_root>/`):**
   - Default root: `$ARLOG_KEYSTORE_DIR`, else `$XDG_CONFIG_HOME/arlog/keystore`, else `$HOME/.config/arlog/keystore`.
   - Guardrail: canonicalize workspace root (and `.arlog`) and resolved keystore path (or nearest existing ancestor); reject with `KeystoreSecurityViolation` if keystore is equal to or inside workspace root!
   - `device.json` (`0600`): `{ format_version: 1, machine_id, key_id, public_key_b64, signing_seed_b64 }` (zeroized immediately after constructing `SigningKey`).
   - `workspaces/<workspace_id>.json` (`0600`): `{ format_version: 1, workspace_id, protection: "raw" | "argon2id_xchacha20poly1305", salt_b64?, nonce_b64?, key_b64 }` (plain or Argon2id-wrapped 32-byte master key; zeroized on drop).
4. **Recovery Token Layout:**
   - Unwrapped (`arlog-rec-v2:<b64url>`): payload = `workspace_id_utf8_26B || master_key_32B || blake3_checksum_4B` (62 bytes raw).
   - Passphrase-wrapped (`arlog-rec-v2p:<b64url>`): payload = `workspace_id_utf8_26B || salt_16B || nonce_24B || ciphertext_48B(master_key_32B + tag_16B) || blake3_checksum_4B` (118 bytes raw; AAD = `"arlog-rec-v2p\0" || workspace_id`).
5. **Enrolled Workspace Write Semantics:**
   - If `.arlog/machines.json` does NOT exist: `WorkspaceRuntime` wires `NoopEventSigner` (100% `v1.x` behavior).
   - If `.arlog/machines.json` exists: `WorkspaceRuntime` loads local `device.json` and verifies this machine is enrolled and NOT revoked in `.arlog/machines.json`; fails closed on missing/corrupt/untrusted/revoked local identity.
6. **Audit & Verification:**
   - `arlog verify` verifies full BLAKE3 hash chain AND, if `.arlog/machines.json` exists (or any event has `attestation`), verifies every attested event's Ed25519 signature against `.arlog/machines.json` (unsigned legacy events before enrollment remain valid and reported as legacy).
   - `AuditDigest` adds `RiskFlagCode::UntrustedMachineSignature` (`Critical`) when any attested event fails verification or references an unknown/revoked machine.
   - `TaskClaim` renders as `actor@machine_id` when `machine_id` is `Some(_)`, preserving `actor` when `None`.

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Keystore dir set inside workspace or `.arlog/` | Canonical path prefix check before dir/file creation | Fail closed with `KeystoreSecurityViolation`; zero files created | O(path) |
| Tampered event field or `machine_id` on signed event | `Blake3Hasher` + Ed25519 verify | Fail closed with `HashChainMismatch` or `SignatureVerificationFailed` | O(event <= 64 KiB) |
| Forged `attestation` with valid `event.hash` | Ed25519 verify against `.arlog/machines.json` | Fail closed with `SignatureVerificationFailed` and `Critical` audit flag | O(1) |
| Event with `attestation: Some(_)` and `machine_id: None` | `Event::validate_envelope` | Reject immediately with `InvalidInput` | O(1) |
| Revoked local machine attempting local CLI/MCP write | Enrollment check against `.arlog/machines.json` | Fail closed before write tx; zero ledger mutation | O(machines <= 32) |
| Enrolling 33rd machine in workspace | `MachineRegistry::validate` | Reject with `MachineLimitExceeded { max: 32 }` | O(32) |
| Corrupted / typo'd / truncated recovery token | Prefix + size cap (`<= 512 B`) + 4-byte BLAKE3 checksum | Reject with `InvalidRecoveryToken`; zero keystore writes | O(512 B) |
| Wrong passphrase on `arlog-rec-v2p:` or locked workspace key | `XChaCha20Poly1305` AEAD tag check | Fail closed with `KeystoreCryptoError`; zeroize derived key | O(Argon2id mem) |
| Legacy `v1.0–v1.4` unsigned ledger verified in `v2.0` | `attestation == None && machine_id == None` | BLAKE3 hash matches bit-for-bit; passes `arlog verify` cleanly | O(log scan) |

## 6. Falsifiable Acceptance Oracles

1. **O1 — `v1.0–v1.4` Chain Continuity:** Existing `v1.0–v1.4` unsigned events produce identical BLAKE3 hashes and pass `arlog verify` unchanged.
2. **O2 — Machine Init & Signing Round-Trip:** Running `arlog machine init --name desktop` creates `.arlog/machines.json` (public only, zero private bytes) and external `device.json` + `workspaces/<id>.json` (`0600` on Unix); subsequent events & proofs carry `machine_id` and valid Ed25519 `attestation` and pass `arlog verify`.
3. **O3 — Keystore-Inside-Repo Guardrail:** Setting `ARLOG_KEYSTORE_DIR` to the workspace root, `.arlog`, or a subdirectory inside the repo fails closed with `KeystoreSecurityViolation` and creates no files.
4. **O4 — Tamper & Forgery Fail-Closed:** Flipping 1 bit in an attested event's `signature`, `machine_id`, or `payload` fails `arlog verify` and raises `UNTRUSTED_MACHINE_SIGNATURE` (`Critical`) in `AuditDigest`.
5. **O5 — Machine Trust, Revocation & Cap (`32`):** `arlog machine trust` enrolls a peer public key; `arlog machine revoke` marks it revoked and blocks subsequent writes/verification for revoked keys; enrolling a 33rd machine fails with `MachineLimitExceeded`.
6. **O6 — Recovery Token Round-Trip & Faults:** `arlog key export-recovery` / `import-recovery` round-trips both unwrapped (`arlog-rec-v2:`) and passphrase-protected (`arlog-rec-v2p:`) workspace master keys cleanly across two independent keystores; 1-char typo fails checksum with `InvalidRecoveryToken`; wrong passphrase fails AEAD with `KeystoreCryptoError`.
7. **O7 — Cross-Machine Claim Provenance:** Claiming a task on an enrolled machine populates `TaskClaim.machine_id` and renders `actor@machine_id` in `status`, `status --task`, and `report`.
8. **O8 — Quality Gate & Purity:** `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` exits `0`, `#![forbid(unsafe_code)]`, zero `std::fs`/crypto crate imports in `src/core/`.
