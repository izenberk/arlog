# AGENTS.md — arlog (v2.x)

Repository configuration and non-negotiable boundaries for **arlog** (Rust Edition).
Follow the installed global skills (`req-analyzer` -> `jit-spec` -> `spec-implement` -> `redteam-review`, plus `session-handoff`) for process rules and Rust guardrails, and treat `docs/BLUEPRINT.md` and `docs/adr/` as the architecture & ADR reference.

## Repository Metadata

| Key | Value |
| :--- | :--- |
| **Stacks** | `rust` |
| **Architecture Doc** | `docs/BLUEPRINT.md` |
| **Briefs Directory** | `docs/briefs/` |
| **Specs Directory** | `docs/specs/` |
| **ADR Directory** | `docs/adr/` |
| **Handoff Path** | `docs/HANDOFF.md` |
| **Shared Contract Paths** | `src/core/domain/`, `src/core/ports/`, `src/error.rs` |
| **Quality Gate Command** | `cargo fmt --all -- --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --all-targets` |

## Ownership & Write Boundaries

| Path | Mode | Rule |
| :--- | :--- | :--- |
| `src/`, `tests/`, `skills/arlog-ops/` | `agent-delegated` | Implement only from a `LOCKED` spec in `docs/specs/`. |
| `docs/briefs/`, `docs/specs/`, `docs/adr/`, `docs/HANDOFF.md` | `agent-delegated` | Authored via the corresponding skill; specs require human sign-off to move `DRAFT` -> `LOCKED`. |
| `Cargo.toml` | `spec-gated` | Only add crates from the ADR-001 allowlist in `docs/BLUEPRINT.md` or explicitly approved in a `LOCKED` spec / ADR. |
| `docs/BLUEPRINT.md`, `AGENTS.md` | `human-owned` | Read-only unless explicitly asked to edit. |

## Repo-Specific Hard Boundaries

1. **Hexagonal purity:** `src/core/` MUST NOT import `crate::adapters`, `std::fs`, `std::process`, `std::net`, or OS syscall crates. Wire services with static dispatch over `core::ports` traits.
2. **Local-first ledger & sync v2.x:** Zero async runtime (`tokio`) in v2.x (`ADR-002` / `ADR-0008` / `ADR-0009` / `ADR-0010`); `arlog mcp` stays 100% offline/stdio, while cross-machine E2EE sync (`arlog sync` / `arlog serve`) and CLI self-update (`arlog update`, `ADR-0004`) remain strictly synchronous Tier-2 CLI adapters.
3. **Zero `unsafe` & RAII unwind:** Enforce `#![forbid(unsafe_code)]` and `panic = "unwind"` in `[profile.release]` (ADR-003) so lock and zeroize drop guards always execute.
4. **MCP stdio purity:** In `arlog mcp`, `stdout` is strictly reserved for JSON-RPC 2.0 frames (diagnostics go to `stderr` only).
5. **BLAKE3 chain backward compatibility:** New event/state fields must be strictly additive (`skip_serializing_if` when empty/default) so existing `v1.0–v2.x` ledgers verify identically.
6. **Embedded skill & MCP caps:** Keep `skills/arlog-ops/SKILL.md <= 8 KiB`, `skills/arlog-ops/references/cli.md <= 16 KiB`, and MCP `initialize.instructions <= 2 KiB`.

## Execution Ledger (arlog)
This repository uses `arlog` as the source of truth for execution state and verification.
- Load and follow the `arlog-ops` global skill for all ledger operations.
- Session Start: Read the latest handoff/dashboard projection before planning or editing code.
- State Transitions: Record frozen briefs, locked specs, and settled architectural trade-offs.
- Verification Gate: Run verification through the `arlog` verifier before marking any task complete, then update handoff state.
