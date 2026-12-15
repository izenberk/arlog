# Cross-Machine E2EE Sync Guide

> [← Back to README](../../README.md) · [MCP & Security Policy](mcp-and-security.md) · [CLI Reference & Storage](cli-reference.md)

`arlog` syncs execution ledgers across workstations with **end-to-end encryption (`ARLOGBN2`)**, **per-machine Ed25519 event signing**, and **immutable auto-fork reconciliation**—while keeping `arlog mcp` 100% local and offline.

---

## How the 3-Party Zero-Knowledge Model Works

```text
[Machine A] ◀═══ E2EE (ARLOGBN2) ═══▶ [Relay / Git Remote] ◀═══ E2EE (ARLOGBN2) ═══▶ [Machine B]
```

- **Privacy (1 shared E2EE key per project):** Machine A and Machine B share a 256-bit workspace key (transferred via `arlog key export-recovery` / `import-recovery`) to encrypt and decrypt that project's ledger.
- **Authenticity (per-machine Ed25519 keys):** Each workstation keeps its own private signing key in `~/.config/arlog/keystore/device.json` (`%APPDATA%\arlog\keystore\device.json` on Windows, reused across all projects on that machine) and trusts peer public keys (`arlog machine trust`).
- **Zero-Knowledge Relay:** Holds **zero secret keys**—only public keys (workspace Root pubkey + enrolled machine pubkeys) and encrypted blobs. You cannot read plaintext logs on the relay host; read them locally on any enrolled workstation (`arlog status`, `arlog tail`, `arlog report`).
- **Multi-Project Isolation:** Each project gets its own `workspace_id` (ULID), E2EE key, and root key. A single `arlog serve` relay hosts multiple projects cleanly under `<data-dir>/workspaces/<workspace_id>/`.
- **Tokens vs. Passphrases:** Keys are 256-bit random—a passphrase alone cannot recreate a key. `--wrap-passphrase` encrypts the exported token string itself (`arlog-rec-v2p:...` / `arlog-root-v2p:...`). You can re-export fresh tokens from your operator host anytime.
- **Auto-Fork Reconciliation:** Linear remote updates fast-forward cleanly; concurrent offline divergence on the same branch isolates the local divergent tail onto a deterministic `<= 64 B` auto-fork (`<branch>--div-<machine>-<seq>`), preserving every BLAKE3 hash and Ed25519 signature bit-for-bit.
- **Machine-Local Policy Isolation:** `.arlog/config.json` (allowlists, proof suites, `proof_env`) is **never synced**.

---

## Option A: Live Zero-Knowledge Relay (`arlog serve` + `arlog sync watch`) — *Recommended*

> **Transport security:** The zero-dependency relay client strictly requires `http://` (it rejects `https://`). **Never** expose `arlog serve` on a public IP (`0.0.0.0:8787`). Run it over **Tailscale / WireGuard** or an **SSH tunnel** (`ssh -N -L 8787:127.0.0.1:8787 user@vps`).

### 1. On Machine A (Operator Host) — Initialize Identity & Root Authority

```bash
cd /path/to/your/project
arlog machine init --id desktop --name "Workstation"
arlog key init-root --json   # Note workspace_id and root_public_key
```

### 2. On the Relay Host (VPS / Private Server) — Bootstrap & Run

Use a user-owned directory (e.g. `~/.arlog/relay`; avoid `/mnt/c/...` on WSL). Never run `arlog serve` as `root`.

```bash
arlog serve bootstrap \
  --data-dir ~/.arlog/relay \
  --workspace-id "<WORKSPACE_ID>" \
  --root-pubkey "<ROOT_PUBLIC_KEY>"

# Bind strictly to your private Tailscale/WireGuard IP (or 127.0.0.1 for SSH tunnel)
arlog serve run --data-dir ~/.arlog/relay --bind <TAILSCALE_IP>:8787
```

If your VPS uses UFW, allow port `8787` **only on the Tailscale interface** (stays closed to the public internet):

```bash
sudo ufw allow in on tailscale0 to any port 8787 proto tcp
```

<details>
<summary>Optional: Run <code>arlog serve</code> persistently via <code>systemd</code></summary>

Create `/etc/systemd/system/arlog-relay.service` (replace `<USER>` and `<TAILSCALE_IP>`):

```ini
[Unit]
Description=arlog Zero-Knowledge Live Sync Relay
After=network-online.target tailscaled.service
Wants=network-online.target tailscaled.service

[Service]
Type=simple
User=<USER>
ExecStart=/home/<USER>/.local/bin/arlog serve run --data-dir /home/<USER>/.arlog/relay --bind <TAILSCALE_IP>:8787
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now arlog-relay
sudo systemctl status arlog-relay
```

To add a second project later: `sudo systemctl stop arlog-relay` → `arlog serve bootstrap --data-dir ~/.arlog/relay --workspace-id <WS2> --root-pubkey <PK2>` → `sudo systemctl start arlog-relay`. Inspect all hosted `workspace_ids` anytime with `arlog serve status --data-dir ~/.arlog/relay --json`.

</details>

### 3. On Machine A — Save Default Relay, Enroll & Push Initial Snapshot

Save your relay once per workstation (recommended—also prevents accidental Git `origin` fallback):

```bash
arlog sync remote set --global --relay http://<RELAY_HOST>:8787 --disable-git-fallback
arlog sync remote show
```

*(Alternatively, pass `--relay http://<RELAY_HOST>:8787 -u` on a single `sync push`/`pull` to save a per-workspace default after success, or override temporarily with `ARLOG_RELAY=http://<RELAY_HOST>:8787`.)*

Then enroll Machine A and push the initial snapshot (all commands inherit your saved relay automatically):

```bash
arlog machine enroll --id desktop
arlog sync push
arlog sync status
```

Export the recovery token for Machine B (also export the root token if you want Machine B to self-enroll while Machine A is offline):

```bash
arlog key export-recovery --wrap-passphrase "<strong-passphrase>"
# Optional (only if Machine A will be offline when setting up Machine B):
arlog key export-root --wrap-passphrase "<strong-passphrase>"
```

### 4. On Machine B (e.g., Home Laptop) — Join & Sync

If Machine B does not have `device.json` in its keystore yet, create its device identity once in a temp directory first (`arlog machine init`—not `arlog init`—mints a fresh `workspace_id` whenever `.arlog/machines.json` is absent, so running `machine init` inside your repo before `sync pull` would create a separate workspace ID):

```bash
mkdir -p /tmp/arlog-dev-init && cd /tmp/arlog-dev-init
arlog init --no-mcp-json
arlog machine init --id laptop --name "Home Laptop"
arlog machine list            # Copy the 43-char pubkey=<LAPTOP_PUBKEY>
cd ~ && rm -rf /tmp/arlog-dev-init
```

Save the global relay default on Machine B once:

```bash
arlog sync remote set --global --relay http://<RELAY_HOST>:8787 --disable-git-fallback
```

Enroll Machine B on the relay (either from **Machine A** with `arlog machine trust --id laptop --pubkey <LAPTOP_PUBKEY>` + `arlog machine enroll --id laptop`, **or** from Machine B after `arlog key import-root` with `--workspace-id <WORKSPACE_ID> --admin-seq 2`).

Then on **Machine B** inside your cloned project:

```bash
cd /path/to/your/project
arlog init --preset rust
arlog key import-recovery --token "arlog-rec-v2p:..." --passphrase "<strong-passphrase>"
arlog sync pull --workspace-id "<WORKSPACE_ID>"
arlog machine init --id laptop --name "Home Laptop"
arlog sync push
```

*(If Machine B self-enrolled while Machine A was offline, run `arlog machine trust --id laptop --pubkey <LAPTOP_PUBKEY>` once on Machine A before Machine A's next pull.)*

### 5. Daily Live Sync

Keep the foreground watcher running in a terminal tab / `tmux` pane on each active machine (`250ms` stat-only polling safe on WSL2/NTFS, `2s` quiet / `10s` max debounce, live SSE pull + `30s` fallback poll, per-peer quarantine, once-at-startup passphrase unlock with `Zeroizing` cleanup):

```bash
arlog sync watch
```

### Remote Resolution Precedence & Safety

Saved targets live out-of-workspace in owner-only `sync_remotes.json` (`0600`, symlink-rejected, fail-closed on corruption):

- **Relay or Git (`sync push`, `pull`, `status`):** CLI `--relay`/`--remote` > `ARLOG_RELAY` > workspace default > global default > legacy Git `origin` (blocked when `--disable-git-fallback` is set).
- **Relay-only (`sync watch`, `machine enroll`):** CLI `--relay` > `ARLOG_RELAY` > workspace default > global default — **no** legacy Git `origin` fallback (fails closed if unset or set to a Git remote).
- **Explicit-only (`arlog machine revoke`):** Intentionally never inherits a default relay—pass `--relay <URL>` explicitly to revoke on a relay.

---

## Option B: Daemonless Git Orphan Refs (`refs/arlog/*`) or Offline Bundles

No server required—sync directly over your existing Git remote (zero branch or working-tree pollution via `refs/arlog/<workspace_id>/machines/<machine_id>`):

```bash
# Machine A
arlog machine init --id desktop --name "Main Desktop"
arlog key export-recovery --wrap-passphrase "<strong-passphrase>"
arlog sync push

# Machine B (after git clone)
arlog init --preset rust
arlog key import-recovery --token "arlog-rec-v2p:..." --passphrase "<strong-passphrase>"
arlog sync pull                 # Auto-discovers workspace, decrypts, verifies & imports
arlog machine init --id laptop --name "Travel Laptop"
arlog sync push
```

Trust `laptop`'s public key on Machine A (`arlog machine trust --id laptop --pubkey <PUBKEY>`) and sync anytime with `arlog sync push` / `pull` / `status`, or transfer air-gapped files via `arlog sync export --out <FILE>` / `arlog sync import --in <FILE>`.

### Migrating from Option B (Git) to Option A (Relay)

Keep your existing `workspace_id`, E2EE key, and trusted machines:
1. Run `arlog key init-root --json` on Machine A.
2. Run `arlog serve bootstrap` on your relay host.
3. Run `arlog machine enroll --relay <URL> --id <ID>` for each already-trusted machine (pubkeys are read automatically from `.arlog/machines.json`).
4. Your relay carries continuous history going forward while old `refs/arlog/*` refs stop receiving updates (delete them anytime via `git push origin --delete refs/arlog/<WORKSPACE_ID>/machines/<MACHINE_ID>`).
