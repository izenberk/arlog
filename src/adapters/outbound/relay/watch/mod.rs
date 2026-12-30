mod emit;
mod sync_ops;
mod wakeup;

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::adapters::outbound::crypto::{
    Ed25519EventSigner, Ed25519SignatureVerifier, FileKeystore,
};
use crate::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use crate::core::domain::{
    DEFAULT_RELAY_TIMEOUT_SECS, DEFAULT_WATCH_DEBOUNCE_MAX_MS, DEFAULT_WATCH_DEBOUNCE_QUIET_MS,
    DEFAULT_WATCH_FALLBACK_POLL_SECS, DEFAULT_WATCH_RECONNECT_MAX_MS,
    DEFAULT_WATCH_RECONNECT_MIN_MS, DEFAULT_WATCH_SCAN_MS, MAX_RELAY_TIMEOUT_SECS,
    MAX_WATCH_FALLBACK_POLL_SECS, MAX_WATCH_SCAN_MS, MIN_WATCH_FALLBACK_POLL_MS, MIN_WATCH_SCAN_MS,
    RelayNotification, WORKSPACE_KEY_BYTES, WatchEventRecord,
};
use crate::core::ports::{Clock, EventSigner};
use crate::core::services::{BackoffPolicy, DebouncePolicy, WatchState};
use crate::error::ArlogError;

use super::fingerprint::{
    WorkspaceFingerprint, compute_workspace_fingerprint, logical_digest_from_payload,
};
use super::http_client::sanitize_server_text;
use super::state::RelayClientStateStore;
use super::transport::RelaySyncTransport;
use super::url::{RelayEndpoint, redact_relay_url};

pub(super) const SSE_NEXT_EVENT_SLICE: Duration = Duration::from_secs(1);
pub(super) const SSE_STABLE_UPTIME_MIN_MS: u64 = 250;
pub(super) const SSE_STABLE_UPTIME_MAX_SECS: u64 = 5;

#[derive(Debug, Clone)]
pub struct SyncWatchConfig {
    pub endpoint: RelayEndpoint,
    pub request_timeout: Duration,
    pub scan_interval: Duration,
    pub debounce_quiet: Duration,
    pub debounce_max: Duration,
    pub fallback_poll: Duration,
    pub reconnect_min: Duration,
    pub reconnect_max: Duration,
}

impl SyncWatchConfig {
    pub fn default_for_endpoint(endpoint: RelayEndpoint) -> Self {
        Self {
            endpoint,
            request_timeout: Duration::from_secs(DEFAULT_RELAY_TIMEOUT_SECS),
            scan_interval: Duration::from_millis(DEFAULT_WATCH_SCAN_MS),
            debounce_quiet: Duration::from_millis(DEFAULT_WATCH_DEBOUNCE_QUIET_MS),
            debounce_max: Duration::from_millis(DEFAULT_WATCH_DEBOUNCE_MAX_MS),
            fallback_poll: Duration::from_secs(DEFAULT_WATCH_FALLBACK_POLL_SECS),
            reconnect_min: Duration::from_millis(DEFAULT_WATCH_RECONNECT_MIN_MS),
            reconnect_max: Duration::from_millis(DEFAULT_WATCH_RECONNECT_MAX_MS),
        }
    }

    pub fn validate(&self) -> Result<(), ArlogError> {
        if self.request_timeout < Duration::from_secs(1)
            || self.request_timeout > Duration::from_secs(MAX_RELAY_TIMEOUT_SECS)
        {
            return Err(ArlogError::InvalidInput {
                field: "timeout",
                reason: "relay timeout must be between 1 and 60 seconds",
            });
        }
        if self.scan_interval < Duration::from_millis(MIN_WATCH_SCAN_MS)
            || self.scan_interval > Duration::from_millis(MAX_WATCH_SCAN_MS)
        {
            return Err(ArlogError::InvalidInput {
                field: "scan_interval",
                reason: "watch scan interval must be between 25ms and 5000ms",
            });
        }
        DebouncePolicy {
            quiet: self.debounce_quiet,
            max_coalesce: self.debounce_max,
        }
        .validate()?;
        if self.fallback_poll < Duration::from_millis(MIN_WATCH_FALLBACK_POLL_MS)
            || self.fallback_poll > Duration::from_secs(MAX_WATCH_FALLBACK_POLL_SECS)
        {
            return Err(ArlogError::InvalidInput {
                field: "fallback_poll",
                reason: "watch fallback poll must be between 100ms and 300s",
            });
        }
        BackoffPolicy {
            min: self.reconnect_min,
            max: self.reconnect_max,
        }
        .validate()?;
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct WatchStats {
    pub pushes: u64,
    pub pulls_applied: u64,
    pub peers_quarantined: u64,
    pub sse_reconnects: u64,
}

use emit::{EmitStatus, emit_record};
use sync_ops::{
    HintPullOutcome, PullPassOutcome, PushOutcome, is_fatal_local_integrity_error,
    verify_local_machine_active,
};
use wakeup::{SseThreadGuard, Wakeup, WatchWakeupQueue, spawn_sse_reader};

/// Two-thread foreground zero-knowledge relay watcher (`arlog sync watch`).
/// Holds `Zeroizing<WorkspaceMasterKey>` and `Ed25519EventSigner` in memory only
/// for the lifetime of the watch session, zeroizing on clean exit or unwind.
pub struct SyncWatcher {
    store: FileStore<Blake3Hasher, SystemClock>,
    clock: SystemClock,
    config: SyncWatchConfig,
    remote_label: String,
    workspace_id: String,
    local_machine_id: String,
    signer: Arc<Ed25519EventSigner>,
    master_key: Zeroizing<[u8; WORKSPACE_KEY_BYTES]>,
    state_store: RelayClientStateStore,
    transport: Arc<RelaySyncTransport<SystemClock>>,
    initial_fp: WorkspaceFingerprint,
    initial_logical_digest: [u8; 32],
}

impl fmt::Debug for SyncWatcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncWatcher")
            .field("remote", &self.remote_label)
            .field("workspace_id", &self.workspace_id)
            .field("local_machine_id", &self.local_machine_id)
            .field("master_key", &"[REDACTED_KEY]")
            .finish()
    }
}

impl SyncWatcher {
    /// Validates local workspace enrollment, local device signing identity, and unlocks
    /// the workspace E2EE key **once** into `Zeroizing` RAM. Performs zero network I/O
    /// so transient relay outages at startup never abort the watcher.
    pub fn open(
        workspace_root: &Path,
        keystore_dir: PathBuf,
        config: SyncWatchConfig,
        passphrase: Option<&Zeroizing<String>>,
    ) -> Result<Self, ArlogError> {
        config.validate()?;
        let store = FileStore::new(workspace_root, Blake3Hasher, SystemClock::new());
        let keystore = FileKeystore::open_for_workspace(keystore_dir, workspace_root)?;
        let signer = Arc::new(keystore.load_device_signer()?);
        let local_machine_id = signer
            .machine_id()
            .ok_or(ArlogError::MachineNotInitialized)?
            .to_owned();

        let (payload, initial_fp) = store.export_sync_payload_verified_with_post_lock(
            &Ed25519SignatureVerifier,
            compute_workspace_fingerprint,
        )?;
        verify_local_machine_active(&payload.machines, &local_machine_id, &signer)?;
        let initial_logical_digest = logical_digest_from_payload(&payload)?;
        let workspace_id = payload.workspace_id;

        let master_key = keystore.load_workspace_key(&workspace_id, passphrase)?;
        let state_store = RelayClientStateStore::open(keystore.root(), workspace_root)?;
        let remote_label = redact_relay_url(&config.endpoint.normalized_url);
        let transport = Arc::new(RelaySyncTransport::new(
            config.endpoint.clone(),
            config.request_timeout.as_secs(),
            Arc::clone(&signer),
            state_store.clone(),
            SystemClock::new(),
        )?);

        Ok(Self {
            store,
            clock: SystemClock::new(),
            config,
            remote_label,
            workspace_id,
            local_machine_id,
            signer,
            master_key,
            state_store,
            transport,
            initial_fp,
            initial_logical_digest,
        })
    }

    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub fn local_machine_id(&self) -> &str {
        &self.local_machine_id
    }

    /// Runs the foreground watcher until `stop` is flipped, stdout hits `BrokenPipe`,
    /// local `.arlog/` fails integrity (`CorruptLedger` / `HashChainMismatch`),
    /// or the relay permanently revokes this workstation (`Err(ArlogError::RelayForbidden)`).
    pub fn run<WOut: Write, WErr: Write>(
        self,
        stop: Arc<AtomicBool>,
        json_mode: bool,
        stdout: &mut WOut,
        stderr: &mut WErr,
    ) -> Result<WatchStats, ArlogError> {
        let mut stats = WatchStats::default();
        let mut watch_state = WatchState::new(
            DebouncePolicy {
                quiet: self.config.debounce_quiet,
                max_coalesce: self.config.debounce_max,
            },
            BackoffPolicy {
                min: self.config.reconnect_min,
                max: self.config.reconnect_max,
            },
        );
        let mut last_fp = self.initial_fp;
        let mut last_logical_digest = self.initial_logical_digest;
        let mut push_retry_needed = false;
        let mut startup_slot_verified = false;

        let started = WatchEventRecord::Started {
            ts: self.clock.utc_rfc3339(),
            remote: self.remote_label.clone(),
            workspace_id: self.workspace_id.clone(),
            machine_id: self.local_machine_id.clone(),
            fallback_poll_secs: self.config.fallback_poll.as_secs(),
        };
        if matches!(
            emit_record(&started, json_mode, stdout, stderr)?,
            EmitStatus::BrokenPipe
        ) {
            return Ok(stats);
        }

        // Spawn dedicated SSE reader thread guarded by RAII join-on-drop.
        let queue = Arc::new(WatchWakeupQueue::default());
        let sse_handle = spawn_sse_reader(
            Arc::clone(&self.transport),
            self.workspace_id.clone(),
            self.local_machine_id.clone(),
            self.remote_label.clone(),
            BackoffPolicy {
                min: self.config.reconnect_min,
                max: self.config.reconnect_max,
            },
            Arc::clone(&queue),
            Arc::clone(&stop),
        )?;
        let _sse_guard = SseThreadGuard {
            stop: Arc::clone(&stop),
            queue: Arc::clone(&queue),
            handle: Some(sse_handle),
        };

        // Initial catch-up pass: pull peer snapshots and push local if slot absent OR
        // local state differs from the last pushed logical digest (pre-watch edits).
        let mut last_fallback_poll = Instant::now();
        let mut sse_connected_once = false;
        let mut pipe_closed = false;

        let initial_has_unpushed_local = self.has_unpushed_local_state(last_logical_digest);

        if !stop.load(Ordering::Acquire) {
            match self.pull_all_peers(
                &mut watch_state,
                &mut last_fp,
                &mut last_logical_digest,
                &mut stats,
                &stop,
                json_mode,
                stdout,
                stderr,
            )? {
                PullPassOutcome::Ok { self_slot_present } => {
                    startup_slot_verified = true;
                    if !self_slot_present || initial_has_unpushed_local {
                        match self.push_local_snapshot(
                            &mut last_fp,
                            &mut last_logical_digest,
                            &mut stats,
                            &stop,
                            json_mode,
                            stdout,
                            stderr,
                        )? {
                            PushOutcome::Pushed => {
                                watch_state.clear_pending_push();
                                push_retry_needed = false;
                            }
                            PushOutcome::TransientFailed => push_retry_needed = true,
                            PushOutcome::ConflictPaused => push_retry_needed = false,
                            PushOutcome::BrokenPipe => pipe_closed = true,
                        }
                    }
                }
                PullPassOutcome::TransientFailed => {
                    if initial_has_unpushed_local {
                        push_retry_needed = true;
                    }
                }
                PullPassOutcome::BrokenPipe => {
                    pipe_closed = true;
                }
            }
        }

        // Main coordinator loop.
        while !pipe_closed && !stop.load(Ordering::Acquire) {
            let (wakeups, mut need_full_pull, fatal_revoked) =
                queue.wait_and_drain(self.config.scan_interval, &stop);

            if let Some(reason) = fatal_revoked {
                let rec = WatchEventRecord::FatalRevoked {
                    ts: self.clock.utc_rfc3339(),
                    remote: self.remote_label.clone(),
                    detail: reason.clone(),
                };
                let _ = emit_record(&rec, json_mode, stdout, stderr);
                stop.store(true, Ordering::Release);
                return Err(ArlogError::RelayForbidden { reason });
            }

            if stop.load(Ordering::Acquire) {
                break;
            }

            // Coalesce burst SnapshotHints per peer keeping only the highest snapshot_seq.
            let mut coalesced_hints: BTreeMap<String, RelayNotification> = BTreeMap::new();
            let mut reconnected_now = false;

            for wakeup in wakeups {
                match wakeup {
                    Wakeup::SseConnected => {
                        if sse_connected_once {
                            stats.sse_reconnects = stats.sse_reconnects.saturating_add(1);
                        }
                        sse_connected_once = true;
                        reconnected_now = true;
                        need_full_pull = true;
                        let rec = WatchEventRecord::SseConnected {
                            ts: self.clock.utc_rfc3339(),
                            remote: self.remote_label.clone(),
                        };
                        if matches!(
                            emit_record(&rec, json_mode, stdout, stderr)?,
                            EmitStatus::BrokenPipe
                        ) {
                            pipe_closed = true;
                            break;
                        }
                    }
                    Wakeup::SseDisconnected {
                        reason,
                        retry_in_ms,
                    } => {
                        let rec = WatchEventRecord::SseDisconnected {
                            ts: self.clock.utc_rfc3339(),
                            remote: self.remote_label.clone(),
                            reason,
                            retry_in_ms,
                        };
                        if matches!(
                            emit_record(&rec, json_mode, stdout, stderr)?,
                            EmitStatus::BrokenPipe
                        ) {
                            pipe_closed = true;
                            break;
                        }
                    }
                    Wakeup::SnapshotHint(notif) => {
                        if notif.machine_id != self.local_machine_id {
                            let replace = coalesced_hints
                                .get(&notif.machine_id)
                                .is_none_or(|cur| notif.snapshot_seq >= cur.snapshot_seq);
                            if replace {
                                coalesced_hints.insert(notif.machine_id.clone(), notif);
                            }
                        }
                    }
                }
            }
            if pipe_closed {
                break;
            }

            // Local stat-only metadata fingerprint check (fail-closed on local corruption/symlinks).
            let now = Instant::now();
            match compute_workspace_fingerprint(self.store.arlog_dir()) {
                Ok(current_fp) => {
                    if current_fp.machines_blake3 != last_fp.machines_blake3 {
                        let cleared = watch_state.clear_untrusted_quarantines();
                        for mid in cleared {
                            let rec = WatchEventRecord::PeerCleared {
                                ts: self.clock.utc_rfc3339(),
                                machine_id: mid,
                                reason: "local .arlog/machines.json updated".to_owned(),
                            };
                            if matches!(
                                emit_record(&rec, json_mode, stdout, stderr)?,
                                EmitStatus::BrokenPipe
                            ) {
                                pipe_closed = true;
                                break;
                            }
                        }
                        need_full_pull = true;
                    }
                    if current_fp.full_blake3 != last_fp.full_blake3 {
                        last_fp = current_fp;
                        watch_state.note_local_change(now);
                    }
                }
                Err(err) if is_fatal_local_integrity_error(&err) => {
                    return Err(err);
                }
                Err(err) => {
                    let rec = WatchEventRecord::TransientError {
                        ts: self.clock.utc_rfc3339(),
                        context: "local_scan".to_owned(),
                        detail: sanitize_server_text(&err.to_string()),
                    };
                    if matches!(
                        emit_record(&rec, json_mode, stdout, stderr)?,
                        EmitStatus::BrokenPipe
                    ) {
                        pipe_closed = true;
                    }
                }
            }
            if pipe_closed {
                break;
            }

            // Fallback poll timer (default 30s).
            let fallback_due =
                now.saturating_duration_since(last_fallback_poll) >= self.config.fallback_poll;
            if fallback_due {
                need_full_pull = true;
                last_fallback_poll = now;
            }

            // Pull phase: full slot reconciliation or coalesced SSE hints.
            if need_full_pull {
                match self.pull_all_peers(
                    &mut watch_state,
                    &mut last_fp,
                    &mut last_logical_digest,
                    &mut stats,
                    &stop,
                    json_mode,
                    stdout,
                    stderr,
                )? {
                    PullPassOutcome::Ok { self_slot_present } => {
                        if !startup_slot_verified {
                            startup_slot_verified = true;
                            if !self_slot_present {
                                push_retry_needed = true;
                            }
                        }
                    }
                    PullPassOutcome::TransientFailed => {}
                    PullPassOutcome::BrokenPipe => {
                        pipe_closed = true;
                        break;
                    }
                }
            } else if !coalesced_hints.is_empty() {
                let mut escalate_full_pull = false;
                for hint in coalesced_hints.values() {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    match self.pull_from_hint(
                        hint,
                        &mut watch_state,
                        &mut last_fp,
                        &mut last_logical_digest,
                        &mut stats,
                        &stop,
                        json_mode,
                        stdout,
                        stderr,
                    )? {
                        HintPullOutcome::Done => {}
                        HintPullOutcome::NeedsFullPull => {
                            escalate_full_pull = true;
                        }
                        HintPullOutcome::BrokenPipe => {
                            pipe_closed = true;
                            break;
                        }
                    }
                }
                if pipe_closed || stop.load(Ordering::Acquire) {
                    break;
                }
                if escalate_full_pull
                    && matches!(
                        self.pull_all_peers(
                            &mut watch_state,
                            &mut last_fp,
                            &mut last_logical_digest,
                            &mut stats,
                            &stop,
                            json_mode,
                            stdout,
                            stderr,
                        )?,
                        PullPassOutcome::BrokenPipe
                    )
                {
                    pipe_closed = true;
                    break;
                }
            }

            if stop.load(Ordering::Acquire) {
                break;
            }

            // Push phase: debounced local changes OR buffered offline retry on reconnect/fallback.
            let push_due = watch_state.poll_push_due(Instant::now())
                || (push_retry_needed && (reconnected_now || fallback_due));
            if push_due {
                match self.push_local_snapshot(
                    &mut last_fp,
                    &mut last_logical_digest,
                    &mut stats,
                    &stop,
                    json_mode,
                    stdout,
                    stderr,
                )? {
                    PushOutcome::Pushed => {
                        watch_state.clear_pending_push();
                        push_retry_needed = false;
                    }
                    PushOutcome::TransientFailed => {
                        push_retry_needed = true;
                    }
                    PushOutcome::ConflictPaused => {
                        push_retry_needed = false;
                    }
                    PushOutcome::BrokenPipe => {
                        pipe_closed = true;
                        break;
                    }
                }
            }
        }

        // Cooperative teardown: stop & join SSE thread explicitly before emitting Stopped.
        stop.store(true, Ordering::Release);
        queue.wake_all();
        drop(_sse_guard);

        if !pipe_closed {
            let stopped = WatchEventRecord::Stopped {
                ts: self.clock.utc_rfc3339(),
                pushes: stats.pushes,
                pulls_applied: stats.pulls_applied,
                peers_quarantined: stats.peers_quarantined,
                sse_reconnects: stats.sse_reconnects,
            };
            let _ = emit_record(&stopped, json_mode, stdout, stderr);
        }

        Ok(stats)
    }
}
