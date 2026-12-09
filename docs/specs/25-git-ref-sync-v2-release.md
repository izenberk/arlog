# Technical Specification — Slice 25: Git Orphan Ref Transport (`refs/arlog/*`) & `v2.0.0` Release

## 1. Metadata & Ownership Mode

- **Slice:** `25-git-ref-sync-v2-release` (`v2.0` Phase 4/4)
- **Status:** `LOCKED` (approved under user full-auto authorization)
- **Owner Mode:** `agent-delegated`
- **Linked Brief / ADR:** `docs/briefs/22-v2-0-cross-machine-sync.md`, `docs/adr/0008-v2-cross-machine-architecture.md`
- **Target Paths:**
  - Create:
    - `src/adapters/outbound/git/sync_transport.rs`
    - `src/adapters/inbound/cli/sync_remote.rs`
    - `tests/v2_git_ref_sync.rs`
  - Modify:
    - `src/error.rs`
    - `src/core/domain/{bounds,sync}.rs`
    - `src/core/ports/outbound.rs`
    - `src/core/services/{mod,sync_planner}.rs`
    - `src/adapters/outbound/{mod,git/mod,git/process,filestore/sync}.rs`
    - `src/adapters/inbound/cli/{mod,args,sync}.rs`
    - `src/adapters/inbound/mcp/protocol.rs`
    - `skills/arlog-ops/SKILL.md`
    - `skills/arlog-ops/references/cli.md`
    - `README.md`
    - `Cargo.toml` (version bump `1.4.1` -> `2.0.0` only; zero new crates)
  - Read-Only (DO NOT TOUCH): `docs/BLUEPRINT.md`, `AGENTS.md`

## 2. Scope & Explicit Non-Goals

- **In Scope:**
  1. Pure outbound port `SyncTransport` (`src/core/ports/outbound.rs`) and domain ref/status types (`src/core/domain/{bounds,sync}.rs`) plus `apply_plan_to_snapshot` in `src/core/services/sync_planner.rs` for multi-peer in-memory validation before commit.
  2. Bounded synchronous Git plumbing transport (`GitRefSyncTransport`, `src/adapters/outbound/git/sync_transport.rs`) publishing/fetching encrypted `ARLOGBN2` bundles under orphan refs `refs/arlog/<workspace_id>/machines/<machine_id>` with zero working-tree/index/branch pollution, `<= 60s` timeout + Unix process-group kill, `<= 64 MiB` pre-read blob cap, and `-c protocol.ext.allow=never`.
  3. Tier-2 `HumanCli` subcommands:
     - `arlog sync push [--remote <NAME>] [--passphrase <P>] [--timeout <1..=60>] [--json]`
     - `arlog sync pull [--remote <NAME>] [--machine <ID>] [--workspace-id <ULID>] [--passphrase <P>] [--timeout <1..=60>] [--dry-run] [--json]`
     - `arlog sync status [--remote <NAME>] [--workspace-id <ULID>] [--timeout <1..=60>] [--offline] [--json]`
  4. Multi-peer batch validation and commit (`FileStore::execute_sync_import_batch`) so pulling multiple peers verifies all signatures, AEAD payloads, hash chains, and `SyncPlan`s before writing a single byte to `.arlog/`.
  5. `v2.0.0` Release Polish: update `skills/arlog-ops/SKILL.md` (`<= 8 KiB`), `skills/arlog-ops/references/cli.md` (`<= 16 KiB`), `MCP_INITIALIZE_INSTRUCTIONS` (`<= 2 KiB`), `README.md`, and bump `Cargo.toml` to `2.0.0`.
- **Non-Goals:** New Cargo crates, `tokio`/async runtime, always-on server / Remote MCP (`v2.1`), workspace master-key rotation, OS native keychains, syncing `.arlog/config.json`, or adding network/sync MCP tools.

## 3. Public Contracts & Constants

### 3.1 Bounds & Ref Helpers (`src/core/domain/bounds.rs`)
- `MAX_SYNC_TIMEOUT_SECS: u64 = 60` (`DEFAULT_SYNC_TIMEOUT_SECS = 60`)
- `MAX_SYNC_REMOTE_REFS: usize = 64`
- `MAX_GIT_REMOTE_NAME_BYTES: usize = 64`
- `MAX_SYNC_LIST_STDOUT_BYTES: usize = 1_048_576` (1 MiB for `ls-remote` / `for-each-ref`)
- `SYNC_REF_PREFIX: &str = "refs/arlog"`
- `SYNC_BUNDLE_BLOB_NAME: &str = "bundle.arlog"`
- `validate_git_remote_name(name: &str) -> Result<(), ArlogError>` (strict `[A-Za-z0-9._-]`, `<= 64 B`, no leading `.`/`-`, no trailing `.`, no `..`, no reserved device names)
- `validate_sync_timeout_secs(secs: u64) -> Result<(), ArlogError>` (`1..=60`)
- `format_machine_sync_ref(workspace_id: &str, machine_id: &str) -> Result<String, ArlogError>`
- `parse_machine_sync_ref(ref_name: &str) -> Option<(&str, &str)>` (strictly validates 26-char Crockford ULID `workspace_id` and `machine_id`, exact 5 segments `refs/arlog/<ws>/machines/<mid>`)

### 3.2 Domain Types (`src/core/domain/sync.rs`) & Errors (`src/error.rs`)
- `RemoteSyncRef { pub workspace_id: String, pub machine_id: String, pub ref_name: String, pub commit_oid: String }`
- `RemoteRefTrustStatus`: `Active | Revoked | Untrusted | Bootstrap`
- `RemoteRefSyncState`: `Synced | RemoteUpdated | NotFetched | LocalOnly`
- `RemoteMachineRefStatus { pub machine_id: String, pub ref_name: String, pub remote_oid: Option<String>, pub local_tracking_oid: Option<String>, pub trust_status: RemoteRefTrustStatus, pub ref_state: RemoteRefSyncState }`
- New `ArlogError` variants (mapped in CLI -> `EXIT_ERROR` and `McpToolErrorCode`):
  - `SyncTransportFailed { remote: String, reason: String }`
  - `SyncTimeout { remote: String, timeout_secs: u64 }`

### 3.3 Outbound Port (`src/core/ports/outbound.rs`) & Service Helper
- `pub trait SyncTransport`:
  - `fn remote_name(&self) -> &str;`
  - `fn remote_url_redacted(&self) -> Result<String, ArlogError>;`
  - `fn list_remote_refs(&self, workspace_id: Option<&str>) -> Result<Vec<RemoteSyncRef>, ArlogError>;`
  - `fn list_local_tracking_refs(&self, workspace_id: &str) -> Result<BTreeMap<String, String>, ArlogError>;`
  - `fn push_bundle(&self, workspace_id: &str, machine_id: &str, wire: &[u8]) -> Result<RemoteSyncRef, ArlogError>;`
  - `fn fetch_bundle(&self, remote_ref: &RemoteSyncRef) -> Result<Vec<u8>, ArlogError>;`
  - `fn record_fetched_tracking_ref(&self, remote_ref: &RemoteSyncRef) -> Result<(), ArlogError>;`
- `apply_plan_to_snapshot(snapshot: &mut LocalWorkspaceSnapshot, plan: &SyncPlan)` in `src/core/services/sync_planner.rs`.

## 4. Data Layout / Execution Mechanics

1. **Orphan Ref Plumbing Layout (Zero Working-Tree/Index/Branch/Shallow Pollution):**
   - Remote ref: `refs/arlog/<workspace_id>/machines/<machine_id>`
   - Local tracking ref: `refs/arlog/remotes/<remote>/<workspace_id>/machines/<machine_id>`
   - **Isolated ephemeral staging repo (`TempDir` bare repo):** Both `push_bundle` and `fetch_bundle` stage Git objects inside a transport-scoped ephemeral bare repo (auto-deleted on `Drop`), guaranteeing zero `.git/shallow`, `.git/objects/`, or `refs/arlog/tmp/*` pollution of the user's live repository on failed, hostile, or `--dry-run` operations.
   - **Push sequence:** Validate `remote` exists (`git remote get-url --push -- <remote>`), reject leading `-` / `ext::`, verify `wire.len() <= MAX_SYNC_BUNDLE_BYTES`, write blob (`git hash-object -w --stdin` via scoped writer thread), write single-entry tree (`git mktree` with `100644 blob <blob_oid>\tbundle.arlog\n`), create orphan commit (`git commit-tree <tree_oid>` with fixed zero-metadata env `GIT_AUTHOR_NAME=arlog`, `GIT_AUTHOR_EMAIL=arlog@local`, `GIT_AUTHOR_DATE=1970-01-01T00:00:00Z`, `GIT_COMMITTER_*` identical, message `"arlog e2ee sync snapshot"`), execute `git -c protocol.ext.allow=never -c push.gpgSign=false -c gc.auto=0 -c maintenance.auto=false push --no-verify -- <push_url> +<stage_ref>:<remote_ref>`, then locally mirror the verified orphan commit into the live tracking ref on success.
   - **Fetch sequence:** Fetch single ref into the isolated staging repo via `git -c protocol.ext.allow=never -c fetch.fsckObjects=true -c gc.auto=0 -c maintenance.auto=false fetch --no-tags --no-recurse-submodules --depth=1 -- <fetch_url> +<remote_ref>:<stage_ref>`. Reject non-orphan commits (`git cat-file commit` contains any `parent ` header), verify resolved commit OID matches `remote_ref.commit_oid`, inspect `git ls-tree --full-tree -z <commit_oid>` to assert strictly one `100644 blob <blob_oid>\tbundle.arlog` entry, verify `git cat-file -s <blob_oid> <= MAX_SYNC_BUNDLE_BYTES` BEFORE reading bytes, then read via `git cat-file blob <blob_oid>` with `max_stdout_bytes = MAX_SYNC_BUNDLE_BYTES`.
2. **Process Safety, Cumulative Deadline & Environment Hygiene (`git/process.rs`):**
   - `GitRefSyncTransport` tracks a single shared wall-clock `deadline = Instant::now() + Duration::from_secs(timeout_secs)` across all Git invocations in a sync command (enforcing `<= 60s` total even across multi-peer pulls).
   - `run_git_bounded_with_options` constructs `GitProcessGuard` inside `thread::scope` before spawning scoped pipe threads (preventing drop-order deadlocks), sets `GIT_TERMINAL_PROMPT=0`, `LC_ALL=C`, `LANG=C`, Unix `process_group(0)`, and `waitid(..., NOWAIT)` + `SIGTERM` -> 250ms grace -> `SIGKILL` process-group teardown on timeout or stdout overflow.
   - `GitWorkspaceStateProvider` retains its narrow local-only env allowlist; `GitRefSyncTransport` additionally forwards SSH/TLS/proxy env vars (`SSH_AUTH_SOCK`, `SSH_AGENT_PID`, `GIT_SSH`, `GIT_SSH_COMMAND`, `HTTP(S)_PROXY`, `NO_PROXY`, `ALL_PROXY`, `SSL_CERT_FILE/DIR`, `GIT_SSL_CAINFO/CAPATH`, `XDG_RUNTIME_DIR/DATA_HOME/CACHE_HOME`).
   - Remote URLs and Git `stderr` diagnostics redact any `scheme://userinfo@host` or `user:pass@host:` credentials and strip ANSI/control chars before emission.
3. **Pull Trust Order, Pre-Fetch Guards & All-or-Nothing Batch Commit:**
   - Pre-fetch fail-closed checks reject missing local workspace key, `> MAX_ENROLLED_MACHINES` peer refs, already-revoked peer refs, and zero-active-trusted peer sets before downloading any remote blob.
   - For every fetched bundle: parse `ARLOGBN2` envelope, assert `header.workspace_id == workspace_id` AND `header.sender_machine_id == remote_ref.machine_id` (blocking cross-ref replay/spoofing), and verify known senders' Ed25519 signatures before keystore KDF.
   - Inside `FileStore::execute_sync_import_batch(dry_run, ...)`: sort bundles deterministically (`known_in_local_reg desc`, `created_at asc`, `machine_id asc`), open/verify/plan ALL bundles against a rolling in-memory `LocalWorkspaceSnapshot`, then re-verify ALL bundle senders AND ALL newly imported events against the final merged registry (blocking transitive revoked-machine event smuggling). Commit all non-empty `SyncPlan`s inside a single batch-scoped staging directory and unified LIFO `RollbackOp` log (including `.arlog/HEAD`, `machines.json`, branches, and fast-forwards).

## 5. Failure & Safety Matrix

| Adversarial Input / Fault | Detection Mechanism | Required Behavior | Max Resource Impact |
| :--- | :--- | :--- | :--- |
| Malicious `--remote` flag (`--upload-pack=...`, `ext::sh...`, `../x`) | `validate_git_remote_name` + `git remote get-url --` + `protocol.ext.allow=never` | Fail closed with `InvalidInput` / `SyncTransportFailed`; zero Git exec of URLs | O(1) |
| Hung remote / slow transport (`> timeout_secs`, max `60s`) | `run_git_bounded_with_stdin` deadline + Unix `kill_process_group` | Abort cleanly with `SyncTimeout`; zero orphan child processes, zero `.arlog/` writes | `<= 60s` wall clock |
| Oversized remote blob (`> 64 MiB`) | `git cat-file -s <blob_oid>` pre-read check + bounded stdout cap | Fail closed with `PayloadLimitExceeded` before full read/decrypt | O(1) metadata check |
| Malformed remote tree (extra files, symlink mode `120000`, missing `bundle.arlog`) | Strict `git ls-tree --full-tree -z` single-entry validation | Fail closed with `SyncBundleInvalid`; zero `.arlog/` writes | O(tree entry) |
| Cross-machine ref spoofing (Machine A's bundle placed under `machines/machine-b`) | `header.sender_machine_id == remote_ref.machine_id` check | Fail closed with `SyncBundleInvalid` before KDF/decrypt | O(header <= 4 KiB) |
| Remote ref flood (`> 64` refs under `refs/arlog/`) | `MAX_SYNC_REMOTE_REFS` cap in `ls-remote` parser | Fail closed with `SyncTransportFailed`; bounded memory | <= 1 MiB stdout |
| Revoked/untrusted/tampered peer ref among multi-peer pull | Pre-KDF sig check + all-or-nothing in-memory batch validation | Fail closed with `SignatureVerificationFailed`/`SyncCryptoError`; zero `.arlog/` writes | <= N * 64 MiB |
| Working-tree/branch/index pollution during push/pull/status | Pure plumbing (`hash-object`, `mktree`, `commit-tree`, `update-ref`, `fetch`, `push`) | `git status --porcelain`, `git branch`, `git tag`, `HEAD` remain 100% unchanged | O(1) |
| Remote URL containing embedded password/token in `sync status` | `redact_remote_url` userinfo stripper | Never emit raw credentials to stdout/JSON | O(URL len) |
| Bundled skill/CLI ref/MCP instructions size regression | Unit & integration byte-cap assertions | `SKILL.md <= 8 KiB`, `cli.md <= 16 KiB`, MCP instructions `<= 2 KiB` | Compile-time `include_str!` |

## 6. Falsifiable Acceptance Oracles

1. **O1 — End-to-End Git Orphan Ref Push & Pull (Local Bare Remote + Bootstrap + Zero Pollution):** Machine A pushes encrypted snapshot to a bare Git remote (`origin`); remote contains only `refs/arlog/<ws>/machines/<machine_a>` with a single `bundle.arlog` blob containing zero plaintext event/config strings; neither Machine A nor Machine B's `git status`, `git branch`, `git tag`, or `HEAD` changes; Machine B bootstraps via `key import-recovery` + `sync pull` (auto-discovering workspace ID), passes `arlog verify`, preserves local `.arlog/config.json`, enrolls itself, pushes its own ref without non-FF contention, and Machine A pulls Machine B's fast-forward cleanly.
2. **O2 — Concurrent Offline Divergence Over Git Refs:** Machine A and Machine B both commit offline events to `main` and push to their independent `refs/arlog/<ws>/machines/<id>` refs (zero push contention); pulling on Machine B deterministically auto-forks its local divergent tail onto `<= 64 B` `<branch>--div-...` and both branches pass `arlog verify`.
3. **O3 — `arlog sync status` (Online, Offline, JSON & Credential Redaction):** Reports workspace ID, local/remote OIDs, `Synced`/`RemoteUpdated`/`NotFetched` states, `Active`/`Revoked`/`Untrusted` trust status, works with `--offline`, and redacts `https://user:secret@host/repo.git` userinfo.
4. **O4 — Dry-Run Safety:** `arlog sync pull --dry-run` reports exact planned outcomes with zero `.arlog/` mutations and zero local tracking ref updates.
5. **O5 — Adversarial Transport & Crypto Rejections:**
   - Hostile remote name (`--upload-pack=evil`, `ext::sh`) fails with `InvalidInput`.
   - Remote tree with symlink or extra file fails with `SyncBundleInvalid`.
   - Cross-ref spoofing (Machine A's valid bundle pushed under `machines/machine-b`) fails with `SyncBundleInvalid`.
   - Oversized remote blob (`> 64 MiB` via test cap / blob check) fails with `PayloadLimitExceeded`.
   - Hung git binary exceeds `--timeout 1` and fails with `SyncTimeout` while reaping its process group.
   - Revoked/tampered peer in a 2-peer pull fails closed atomically with zero partial `.arlog/` writes.
6. **O6 — `v2.0.0` Release & Budget Invariants:** `arlog --version` prints `arlog 2.0.0`, `SKILL.md <= 8 KiB`, `references/cli.md <= 16 KiB`, `MCP_INITIALIZE_INSTRUCTIONS <= 2 KiB`, `Cargo.toml` has zero new crates, `src/core/` remains pure, and `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` exits `0`.
