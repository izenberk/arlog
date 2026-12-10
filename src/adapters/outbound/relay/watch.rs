use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};
use zeroize::Zeroizing;

use crate::adapters::outbound::crypto::{
    Ed25519EventSigner, Ed25519SignatureVerifier, FileKeystore, open_and_verify_sync_bundle,
    parse_sync_bundle_envelope, seal_sync_bundle, verify_bundle_signature,
};
use crate::adapters::outbound::{Blake3Hasher, FileStore, SystemClock};
use crate::core::domain::{
    BranchSyncOutcome, DEFAULT_RELAY_TIMEOUT_SECS, DEFAULT_WATCH_DEBOUNCE_MAX_MS,
    DEFAULT_WATCH_DEBOUNCE_QUIET_MS, DEFAULT_WATCH_FALLBACK_POLL_SECS,
    DEFAULT_WATCH_RECONNECT_MAX_MS, DEFAULT_WATCH_RECONNECT_MIN_MS, DEFAULT_WATCH_SCAN_MS,
    MAX_RELAY_TIMEOUT_SECS, MAX_WATCH_FALLBACK_POLL_SECS, MAX_WATCH_QUEUE_EVENTS,
    MAX_WATCH_SCAN_MS, MIN_WATCH_FALLBACK_POLL_MS, MIN_WATCH_SCAN_MS, MachineRegistry,
    QuarantineReason, QuarantinedPeer, RELAY_CLIENT_IO_POLL_MS, RelayNotification,
    RelaySnapshotSlot, RemoteSyncRef, WORKSPACE_KEY_BYTES, WatchEventRecord,
    format_machine_sync_ref,
};
use crate::core::ports::{Clock, EventSigner, SyncTransport};
use crate::core::services::{
    BackoffPolicy, DebouncePolicy, WatchState, apply_plan_to_snapshot, plan_sync_import,
    verify_event_attestations,
};
use crate::error::ArlogError;

use super::fingerprint::{
    WorkspaceFingerprint, compute_workspace_fingerprint, logical_digest_from_local,
    logical_digest_from_payload,
};
use super::http_client::sanitize_server_text;
use super::sse::RelaySseEvent;
use super::state::RelayClientStateStore;
use super::transport::RelaySyncTransport;
use super::url::{RelayEndpoint, redact_relay_url};

const SSE_NEXT_EVENT_SLICE: Duration = Duration::from_secs(1);
const SSE_STABLE_UPTIME_MIN_MS: u64 = 250;
const SSE_STABLE_UPTIME_MAX_SECS: u64 = 5;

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

#[derive(Debug)]
enum Wakeup {
    SseConnected,
    SseDisconnected { reason: String, retry_in_ms: u64 },
    SnapshotHint(RelayNotification),
}

#[derive(Default)]
struct WakeupQueueInner {
    items: VecDeque<Wakeup>,
    full_pull_pending: bool,
    fatal_revoked: Option<String>,
}

#[derive(Default)]
struct WatchWakeupQueue {
    mu: Mutex<WakeupQueueInner>,
    cv: Condvar,
}

impl WatchWakeupQueue {
    fn push_wakeup(&self, wakeup: Wakeup) {
        let mut inner = self.mu.lock();
        if inner.items.len() >= MAX_WATCH_QUEUE_EVENTS {
            if matches!(wakeup, Wakeup::SnapshotHint(_)) {
                inner
                    .items
                    .retain(|item| !matches!(item, Wakeup::SnapshotHint(_)));
                inner.full_pull_pending = true;
            } else {
                let before = inner.items.len();
                inner
                    .items
                    .retain(|item| !matches!(item, Wakeup::SnapshotHint(_)));
                if inner.items.len() < before {
                    inner.full_pull_pending = true;
                } else {
                    let _ = inner.items.pop_front();
                }
                if inner.items.len() < MAX_WATCH_QUEUE_EVENTS {
                    inner.items.push_back(wakeup);
                }
            }
        } else {
            inner.items.push_back(wakeup);
        }
        self.cv.notify_one();
    }

    fn request_full_pull(&self) {
        let mut inner = self.mu.lock();
        inner.full_pull_pending = true;
        self.cv.notify_one();
    }

    fn set_fatal_revoked(&self, reason: String) {
        let mut inner = self.mu.lock();
        if inner.fatal_revoked.is_none() {
            inner.fatal_revoked = Some(reason);
        }
        self.cv.notify_all();
    }

    fn wake_all(&self) {
        let _guard = self.mu.lock();
        self.cv.notify_all();
    }

    fn wait_and_drain(
        &self,
        timeout: Duration,
        stop: &AtomicBool,
    ) -> (Vec<Wakeup>, bool, Option<String>) {
        let mut inner = self.mu.lock();
        if inner.items.is_empty()
            && !inner.full_pull_pending
            && inner.fatal_revoked.is_none()
            && !stop.load(Ordering::Acquire)
        {
            let _ = self.cv.wait_for(&mut inner, timeout);
        }
        let items: Vec<Wakeup> = inner.items.drain(..).collect();
        let full_pull = inner.full_pull_pending;
        inner.full_pull_pending = false;
        let fatal = inner.fatal_revoked.clone();
        (items, full_pull, fatal)
    }
}

struct SseThreadGuard {
    stop: Arc<AtomicBool>,
    queue: Arc<WatchWakeupQueue>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for SseThreadGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.queue.wake_all();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

enum EmitStatus {
    Ok,
    BrokenPipe,
}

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

    fn has_unpushed_local_state(&self, current_logical: [u8; 32]) -> bool {
        let local_pushed = self
            .state_store
            .pushed_snapshot_seq(
                &self.config.endpoint.normalized_url,
                &self.workspace_id,
                &self.local_machine_id,
            )
            .unwrap_or(0);
        if local_pushed == 0 {
            return true;
        }
        let current_hex = blake3::Hash::from(current_logical).to_hex().to_string();
        match self.state_store.pushed_logical_digest(
            &self.config.endpoint.normalized_url,
            &self.workspace_id,
            &self.local_machine_id,
        ) {
            Ok(Some(stored_hex)) => stored_hex != current_hex,
            Ok(None) => false,
            Err(_) => true,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_local_snapshot<WOut: Write, WErr: Write>(
        &self,
        last_fp: &mut WorkspaceFingerprint,
        last_logical_digest: &mut [u8; 32],
        stats: &mut WatchStats,
        stop: &AtomicBool,
        json_mode: bool,
        stdout: &mut WOut,
        stderr: &mut WErr,
    ) -> Result<PushOutcome, ArlogError> {
        let (payload, capture_fp) = match self.store.export_sync_payload_verified_with_post_lock(
            &Ed25519SignatureVerifier,
            compute_workspace_fingerprint,
        ) {
            Ok(pair) => pair,
            Err(err) if is_fatal_local_integrity_error(&err) => {
                return Err(err);
            }
            Err(err) => {
                let rec = WatchEventRecord::TransientError {
                    ts: self.clock.utc_rfc3339(),
                    context: "push_capture".to_owned(),
                    detail: sanitize_server_text(&err.to_string()),
                };
                return Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PushOutcome::TransientFailed,
                    EmitStatus::BrokenPipe => PushOutcome::BrokenPipe,
                });
            }
        };

        if let Err(err) =
            verify_local_machine_active(&payload.machines, &self.local_machine_id, &self.signer)
        {
            let detail = sanitize_server_text(&err.to_string());
            let rec = WatchEventRecord::FatalRevoked {
                ts: self.clock.utc_rfc3339(),
                remote: self.remote_label.clone(),
                detail: detail.clone(),
            };
            let _ = emit_record(&rec, json_mode, stdout, stderr);
            return Err(ArlogError::RelayForbidden { reason: detail });
        }

        let pushed_logical = logical_digest_from_payload(&payload)?;
        let (header, wire) = seal_sync_bundle(
            &payload,
            &self.master_key,
            &self.signer,
            self.clock.new_ulid(),
            self.clock.utc_rfc3339(),
        )?;

        match self.transport.push_bundle_cancellable(
            &self.workspace_id,
            &self.local_machine_id,
            &wire,
            Some(stop),
        ) {
            Ok(pushed) => {
                *last_logical_digest = pushed_logical;
                *last_fp = capture_fp;
                let logical_hex = blake3::Hash::from(pushed_logical).to_hex().to_string();
                let _ = self.state_store.record_pushed_logical_digest(
                    &self.config.endpoint.normalized_url,
                    &self.workspace_id,
                    &self.local_machine_id,
                    &logical_hex,
                );
                stats.pushes = stats.pushes.saturating_add(1);
                let rec = WatchEventRecord::Pushed {
                    ts: self.clock.utc_rfc3339(),
                    remote: self.remote_label.clone(),
                    machine_id: self.local_machine_id.clone(),
                    bundle_id: header.bundle_id,
                    commit_oid: pushed.commit_oid,
                    bytes: wire.len(),
                    sessions: payload.sessions.len(),
                    branches: payload.total_branches(),
                    events: payload.total_events(),
                };
                Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PushOutcome::Pushed,
                    EmitStatus::BrokenPipe => PushOutcome::BrokenPipe,
                })
            }
            Err(_) if stop.load(Ordering::Acquire) => Ok(PushOutcome::TransientFailed),
            Err(ArlogError::RelayForbidden { reason }) => {
                let rec = WatchEventRecord::FatalRevoked {
                    ts: self.clock.utc_rfc3339(),
                    remote: self.remote_label.clone(),
                    detail: reason.clone(),
                };
                let _ = emit_record(&rec, json_mode, stdout, stderr);
                Err(ArlogError::RelayForbidden { reason })
            }
            Err(ArlogError::RelayConflict { reason }) => {
                let rec = WatchEventRecord::TransientError {
                    ts: self.clock.utc_rfc3339(),
                    context: "push_conflict".to_owned(),
                    detail: sanitize_server_text(&reason),
                };
                Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PushOutcome::ConflictPaused,
                    EmitStatus::BrokenPipe => PushOutcome::BrokenPipe,
                })
            }
            Err(err) => {
                let rec = WatchEventRecord::TransientError {
                    ts: self.clock.utc_rfc3339(),
                    context: "push".to_owned(),
                    detail: sanitize_server_text(&err.to_string()),
                };
                Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PushOutcome::TransientFailed,
                    EmitStatus::BrokenPipe => PushOutcome::BrokenPipe,
                })
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn pull_from_hint<WOut: Write, WErr: Write>(
        &self,
        hint: &RelayNotification,
        watch_state: &mut WatchState,
        last_fp: &mut WorkspaceFingerprint,
        last_logical_digest: &mut [u8; 32],
        stats: &mut WatchStats,
        stop: &AtomicBool,
        json_mode: bool,
        stdout: &mut WOut,
        stderr: &mut WErr,
    ) -> Result<HintPullOutcome, ArlogError> {
        let tracked = self
            .transport
            .list_local_tracking_refs(&self.workspace_id)
            .unwrap_or_default();
        if tracked.get(&hint.machine_id).map(String::as_str) == Some(hint.blake3_hex.as_str()) {
            return Ok(HintPullOutcome::Done);
        }
        if watch_state.is_peer_quarantined(&hint.machine_id, &hint.blake3_hex) {
            return Ok(HintPullOutcome::Done);
        }

        // If the hinted peer is not yet in local machines.json, escalate to FullPull so
        // any trusted peer's enrollment snapshot is imported first before quarantining.
        let local_reg = self.store.load_machine_registry()?;
        let is_known = local_reg
            .as_ref()
            .is_some_and(|reg| reg.machines.contains_key(&hint.machine_id));
        if !is_known {
            return Ok(HintPullOutcome::NeedsFullPull);
        }

        let slot = RelaySnapshotSlot {
            machine_id: hint.machine_id.clone(),
            snapshot_seq: hint.snapshot_seq,
            bundle_id: hint.bundle_id.clone(),
            created_at: hint.updated_at.clone(),
            size_bytes: hint.size_bytes,
            blake3_hex: hint.blake3_hex.clone(),
            updated_at: hint.updated_at.clone(),
        };
        match self.pull_single_peer_slot(
            &slot,
            local_reg.as_ref(),
            watch_state,
            last_fp,
            last_logical_digest,
            stats,
            stop,
            json_mode,
            stdout,
            stderr,
        )? {
            PeerPullOutcome::BrokenPipe => Ok(HintPullOutcome::BrokenPipe),
            PeerPullOutcome::Done { machines_changed } if machines_changed > 0 => {
                Ok(HintPullOutcome::NeedsFullPull)
            }
            PeerPullOutcome::Done { .. } => Ok(HintPullOutcome::Done),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn pull_all_peers<WOut: Write, WErr: Write>(
        &self,
        watch_state: &mut WatchState,
        last_fp: &mut WorkspaceFingerprint,
        last_logical_digest: &mut [u8; 32],
        stats: &mut WatchStats,
        stop: &AtomicBool,
        json_mode: bool,
        stdout: &mut WOut,
        stderr: &mut WErr,
    ) -> Result<PullPassOutcome, ArlogError> {
        let slots = match self.transport.client().list_slots_as_machine_cancellable(
            &self.signer,
            &self.workspace_id,
            Some(stop),
        ) {
            Ok(slots) => slots,
            Err(_) if stop.load(Ordering::Acquire) => return Ok(PullPassOutcome::TransientFailed),
            Err(ArlogError::RelayForbidden { reason }) => {
                let rec = WatchEventRecord::FatalRevoked {
                    ts: self.clock.utc_rfc3339(),
                    remote: self.remote_label.clone(),
                    detail: reason.clone(),
                };
                let _ = emit_record(&rec, json_mode, stdout, stderr);
                return Err(ArlogError::RelayForbidden { reason });
            }
            Err(err) => {
                let rec = WatchEventRecord::TransientError {
                    ts: self.clock.utc_rfc3339(),
                    context: "list_slots".to_owned(),
                    detail: sanitize_server_text(&err.to_string()),
                };
                return Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PullPassOutcome::TransientFailed,
                    EmitStatus::BrokenPipe => PullPassOutcome::BrokenPipe,
                });
            }
        };

        // Prune quarantined entries for peers no longer present on the relay (prevents cap DoS).
        let active_slot_ids: BTreeSet<String> =
            slots.iter().map(|s| s.machine_id.clone()).collect();
        let _ = watch_state.prune_absent_peers(&active_slot_ids);

        let self_slot_present = slots.iter().any(|s| s.machine_id == self.local_machine_id);
        let tracked = self
            .transport
            .list_local_tracking_refs(&self.workspace_id)
            .unwrap_or_default();
        let mut local_reg = self.store.load_machine_registry()?;

        let mut peer_slots: Vec<RelaySnapshotSlot> = slots
            .into_iter()
            .filter(|s| s.machine_id != self.local_machine_id)
            .collect();

        // Deterministic order: active trusted peers first (so newly enrolled peers become
        // trusted during rolling validation), then machine_id ASC.
        peer_slots.sort_by(|a, b| {
            let a_trusted = local_reg
                .as_ref()
                .and_then(|r| r.get_active(&a.machine_id))
                .is_some();
            let b_trusted = local_reg
                .as_ref()
                .and_then(|r| r.get_active(&b.machine_id))
                .is_some();
            b_trusted
                .cmp(&a_trusted)
                .then_with(|| a.machine_id.cmp(&b.machine_id))
        });

        for slot in peer_slots {
            if stop.load(Ordering::Acquire) {
                break;
            }
            if tracked.get(&slot.machine_id).map(String::as_str) == Some(slot.blake3_hex.as_str()) {
                continue;
            }
            if watch_state.is_peer_quarantined(&slot.machine_id, &slot.blake3_hex) {
                continue;
            }

            match self.pull_single_peer_slot(
                &slot,
                local_reg.as_ref(),
                watch_state,
                last_fp,
                last_logical_digest,
                stats,
                stop,
                json_mode,
                stdout,
                stderr,
            )? {
                PeerPullOutcome::BrokenPipe => return Ok(PullPassOutcome::BrokenPipe),
                PeerPullOutcome::Done { machines_changed } => {
                    if machines_changed > 0 {
                        local_reg = self.store.load_machine_registry()?;
                    }
                }
            }
        }

        Ok(PullPassOutcome::Ok { self_slot_present })
    }

    #[allow(clippy::too_many_arguments)]
    fn pull_single_peer_slot<WOut: Write, WErr: Write>(
        &self,
        slot: &RelaySnapshotSlot,
        local_reg: Option<&MachineRegistry>,
        watch_state: &mut WatchState,
        last_fp: &mut WorkspaceFingerprint,
        last_logical_digest: &mut [u8; 32],
        stats: &mut WatchStats,
        stop: &AtomicBool,
        json_mode: bool,
        stdout: &mut WOut,
        stderr: &mut WErr,
    ) -> Result<PeerPullOutcome, ArlogError> {
        // 1. Pre-fetch trust check against local .arlog/machines.json (0 bytes fetched on fail).
        let Some(reg) = local_reg else {
            return self.record_quarantine(
                slot,
                QuarantineReason::PeerUntrusted,
                "local workspace is not enrolled in .arlog/machines.json",
                watch_state,
                stats,
                json_mode,
                stdout,
                stderr,
            );
        };
        match reg.machines.get(&slot.machine_id) {
            None => {
                return self.record_quarantine(
                    slot,
                    QuarantineReason::PeerUntrusted,
                    "peer machine is not trusted in local .arlog/machines.json (run `arlog machine trust`)",
                    watch_state,
                    stats,
                    json_mode,
                    stdout,
                    stderr,
                );
            }
            Some(rec) if rec.is_revoked() => {
                return self.record_quarantine(
                    slot,
                    QuarantineReason::PeerRevoked,
                    "peer machine is revoked in local .arlog/machines.json",
                    watch_state,
                    stats,
                    json_mode,
                    stdout,
                    stderr,
                );
            }
            Some(_) => {}
        }

        let ref_name = format_machine_sync_ref(&self.workspace_id, &slot.machine_id)?;
        let remote_ref = RemoteSyncRef {
            workspace_id: self.workspace_id.clone(),
            machine_id: slot.machine_id.clone(),
            ref_name,
            commit_oid: slot.blake3_hex.clone(),
        };

        // 2. Fetch opaque encrypted snapshot bytes (lock-free, stop-cancellable).
        let wire = match self
            .transport
            .fetch_bundle_cancellable(&remote_ref, Some(stop))
        {
            Ok(bytes) => bytes,
            Err(_) if stop.load(Ordering::Acquire) => {
                return Ok(PeerPullOutcome::Done {
                    machines_changed: 0,
                });
            }
            Err(ArlogError::RelayForbidden { reason }) => {
                let rec = WatchEventRecord::FatalRevoked {
                    ts: self.clock.utc_rfc3339(),
                    remote: self.remote_label.clone(),
                    detail: reason.clone(),
                };
                let _ = emit_record(&rec, json_mode, stdout, stderr);
                return Err(ArlogError::RelayForbidden { reason });
            }
            Err(
                err @ (ArlogError::SyncBundleInvalid { .. }
                | ArlogError::PayloadLimitExceeded { .. }),
            ) => {
                return self.record_quarantine(
                    slot,
                    QuarantineReason::BundleInvalid,
                    &err.to_string(),
                    watch_state,
                    stats,
                    json_mode,
                    stdout,
                    stderr,
                );
            }
            Err(err) => {
                let rec = WatchEventRecord::TransientError {
                    ts: self.clock.utc_rfc3339(),
                    context: format!("fetch:{}", slot.machine_id),
                    detail: sanitize_server_text(&err.to_string()),
                };
                return Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PeerPullOutcome::Done {
                        machines_changed: 0,
                    },
                    EmitStatus::BrokenPipe => PeerPullOutcome::BrokenPipe,
                });
            }
        };

        // 3. Pre-lock envelope, slot binding, and outer Ed25519 signature checks.
        let parsed = match parse_sync_bundle_envelope(&wire) {
            Ok(p) => p,
            Err(err) => {
                return self.record_quarantine(
                    slot,
                    QuarantineReason::BundleInvalid,
                    &err.to_string(),
                    watch_state,
                    stats,
                    json_mode,
                    stdout,
                    stderr,
                );
            }
        };
        if parsed.header.workspace_id != self.workspace_id {
            return self.record_quarantine(
                slot,
                QuarantineReason::BundleInvalid,
                "bundle workspace_id does not match local workspace",
                watch_state,
                stats,
                json_mode,
                stdout,
                stderr,
            );
        }
        if parsed.header.sender_machine_id != slot.machine_id {
            return self.record_quarantine(
                slot,
                QuarantineReason::BundleInvalid,
                "bundle sender_machine_id does not match slot machine_id (spoofing rejected)",
                watch_state,
                stats,
                json_mode,
                stdout,
                stderr,
            );
        }
        if let Err(err) = verify_bundle_signature(&parsed, reg) {
            return self.record_quarantine(
                slot,
                QuarantineReason::SignatureInvalid,
                &err.to_string(),
                watch_state,
                stats,
                json_mode,
                stdout,
                stderr,
            );
        }

        // 4. Single-peer atomic verify + decrypt + plan + commit under exclusive lock.
        //    Track `peer_attributable` strictly inside `plan_fn` so local `.arlog/` corruption
        //    or post-lock errors NEVER falsely quarantine a healthy peer.
        let mut peer_attributable_error = false;
        let import_res = self.store.execute_sync_import_with_post_lock(
            false,
            |local| {
                let pre_logical = logical_digest_from_local(local)?;
                let (hdr, payload) = match open_and_verify_sync_bundle(
                    &wire,
                    local.machines.as_ref(),
                    &self.master_key,
                ) {
                    Ok(res) => res,
                    Err(err) => {
                        peer_attributable_error = true;
                        return Err(err);
                    }
                };
                let plan = match plan_sync_import(
                    local,
                    &payload,
                    &hdr.sender_machine_id,
                    Some(&self.local_machine_id),
                    &Blake3Hasher,
                    &Ed25519SignatureVerifier,
                ) {
                    Ok(plan) => plan,
                    Err(err) => {
                        peer_attributable_error = true;
                        return Err(err);
                    }
                };

                let mut after = local.clone();
                apply_plan_to_snapshot(&mut after, &plan);

                // Monotonic revocation re-verification against the merged registry.
                if let Some(final_reg) = &after.machines {
                    if final_reg.get_active(&hdr.sender_machine_id).is_none() {
                        peer_attributable_error = true;
                        return Err(ArlogError::SignatureVerificationFailed {
                            seq: None,
                            machine_id: hdr.sender_machine_id.clone(),
                            reason: "bundle sender machine is revoked in merged workspace registry"
                                .to_owned(),
                        });
                    }
                    for bw in &plan.new_branches {
                        if let Err(err) = verify_event_attestations(
                            &bw.branch,
                            &bw.local_events,
                            Some(final_reg),
                            &Ed25519SignatureVerifier,
                        ) {
                            peer_attributable_error = true;
                            return Err(err);
                        }
                    }
                    for bw in &plan.replaced_branches {
                        if let Err(err) = verify_event_attestations(
                            &bw.branch,
                            &bw.local_events,
                            Some(final_reg),
                            &Ed25519SignatureVerifier,
                        ) {
                            peer_attributable_error = true;
                            return Err(err);
                        }
                    }
                    for ff in &plan.fast_forwards {
                        if let Err(err) = verify_event_attestations(
                            &ff.branch,
                            &ff.appended_events,
                            Some(final_reg),
                            &Ed25519SignatureVerifier,
                        ) {
                            peer_attributable_error = true;
                            return Err(err);
                        }
                    }
                }

                let post_logical = logical_digest_from_local(&after)?;
                Ok((plan, (hdr, pre_logical, post_logical)))
            },
            compute_workspace_fingerprint,
        );

        let (plan, (hdr, pre_logical, post_logical), post_disk_fp) = match import_res {
            Ok(res) => res,
            Err(err) if peer_attributable_error => {
                let reason = classify_peer_quarantine_reason(&err);
                return self.record_quarantine(
                    slot,
                    reason,
                    &err.to_string(),
                    watch_state,
                    stats,
                    json_mode,
                    stdout,
                    stderr,
                );
            }
            Err(err) if is_fatal_local_integrity_error(&err) => {
                return Err(err);
            }
            Err(err) => {
                let rec = WatchEventRecord::TransientError {
                    ts: self.clock.utc_rfc3339(),
                    context: format!("import:{}", slot.machine_id),
                    detail: sanitize_server_text(&err.to_string()),
                };
                return Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
                    EmitStatus::Ok => PeerPullOutcome::Done {
                        machines_changed: 0,
                    },
                    EmitStatus::BrokenPipe => PeerPullOutcome::BrokenPipe,
                });
            }
        };

        if let Err(err) = self.transport.record_fetched_tracking_ref(&remote_ref) {
            let rec = WatchEventRecord::TransientError {
                ts: self.clock.utc_rfc3339(),
                context: format!("track:{}", slot.machine_id),
                detail: sanitize_server_text(&err.to_string()),
            };
            if matches!(
                emit_record(&rec, json_mode, stdout, stderr)?,
                EmitStatus::BrokenPipe
            ) {
                return Ok(PeerPullOutcome::BrokenPipe);
            }
        }

        if watch_state.clear_peer_quarantine(&slot.machine_id) {
            let rec = WatchEventRecord::PeerCleared {
                ts: self.clock.utc_rfc3339(),
                machine_id: slot.machine_id.clone(),
                reason: "valid snapshot verified and imported".to_owned(),
            };
            if matches!(
                emit_record(&rec, json_mode, stdout, stderr)?,
                EmitStatus::BrokenPipe
            ) {
                return Ok(PeerPullOutcome::BrokenPipe);
            }
        }

        let auto_forked = plan
            .outcomes
            .iter()
            .any(|item| matches!(item.outcome, BranchSyncOutcome::AutoForked { .. }));
        let applied = plan.has_changes();
        let machines_changed = plan.machines_changed;

        if applied {
            stats.pulls_applied = stats.pulls_applied.saturating_add(1);
            if pre_logical == *last_logical_digest && !watch_state.is_push_pending() && !auto_forked
            {
                *last_logical_digest = post_logical;
                *last_fp = post_disk_fp;
            } else {
                *last_fp = post_disk_fp;
                watch_state.note_local_change(Instant::now());
            }
        }

        if machines_changed > 0 {
            let cleared = watch_state.clear_untrusted_quarantines();
            for mid in cleared {
                let rec = WatchEventRecord::PeerCleared {
                    ts: self.clock.utc_rfc3339(),
                    machine_id: mid,
                    reason: "peer trust registry updated from verified snapshot".to_owned(),
                };
                if matches!(
                    emit_record(&rec, json_mode, stdout, stderr)?,
                    EmitStatus::BrokenPipe
                ) {
                    return Ok(PeerPullOutcome::BrokenPipe);
                }
            }
        }

        let rec = WatchEventRecord::Pulled {
            ts: self.clock.utc_rfc3339(),
            remote: self.remote_label.clone(),
            peer_machine_id: slot.machine_id.clone(),
            bundle_id: hdr.bundle_id,
            commit_oid: slot.blake3_hex.clone(),
            applied,
            auto_forked,
            machines_changed,
        };
        Ok(match emit_record(&rec, json_mode, stdout, stderr)? {
            EmitStatus::Ok => PeerPullOutcome::Done { machines_changed },
            EmitStatus::BrokenPipe => PeerPullOutcome::BrokenPipe,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_quarantine<WOut: Write, WErr: Write>(
        &self,
        slot: &RelaySnapshotSlot,
        reason: QuarantineReason,
        raw_detail: &str,
        watch_state: &mut WatchState,
        stats: &mut WatchStats,
        json_mode: bool,
        stdout: &mut WOut,
        stderr: &mut WErr,
    ) -> Result<PeerPullOutcome, ArlogError> {
        let already_same = watch_state.is_peer_quarantined(&slot.machine_id, &slot.blake3_hex);
        let entry = QuarantinedPeer {
            machine_id: slot.machine_id.clone(),
            blake3_hex: slot.blake3_hex.clone(),
            snapshot_seq: Some(slot.snapshot_seq),
            reason,
            detail: sanitize_server_text(raw_detail),
        };
        let inserted = watch_state.quarantine_peer(entry.clone());
        if inserted || !already_same {
            stats.peers_quarantined = stats.peers_quarantined.saturating_add(1);
            let rec = WatchEventRecord::PeerQuarantined {
                ts: self.clock.utc_rfc3339(),
                peer: entry,
            };
            if matches!(
                emit_record(&rec, json_mode, stdout, stderr)?,
                EmitStatus::BrokenPipe
            ) {
                return Ok(PeerPullOutcome::BrokenPipe);
            }
        }
        Ok(PeerPullOutcome::Done {
            machines_changed: 0,
        })
    }
}

enum PushOutcome {
    Pushed,
    TransientFailed,
    ConflictPaused,
    BrokenPipe,
}

enum PullPassOutcome {
    Ok { self_slot_present: bool },
    TransientFailed,
    BrokenPipe,
}

enum HintPullOutcome {
    Done,
    NeedsFullPull,
    BrokenPipe,
}

enum PeerPullOutcome {
    Done { machines_changed: usize },
    BrokenPipe,
}

fn spawn_sse_reader(
    transport: Arc<RelaySyncTransport<SystemClock>>,
    workspace_id: String,
    local_machine_id: String,
    remote_label: String,
    backoff_policy: BackoffPolicy,
    queue: Arc<WatchWakeupQueue>,
    stop: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, ArlogError> {
    let stable_threshold = backoff_policy
        .min
        .saturating_mul(2)
        .max(Duration::from_millis(SSE_STABLE_UPTIME_MIN_MS))
        .min(Duration::from_secs(SSE_STABLE_UPTIME_MAX_SECS));

    thread::Builder::new()
        .name("arlog-sync-watch-sse".to_owned())
        .spawn(move || {
            let mut backoff_state = WatchState::new(DebouncePolicy::default(), backoff_policy);
            let mut used_immediate_retry = false;

            while !stop.load(Ordering::Acquire) {
                match transport.open_event_stream(&workspace_id, &stop) {
                    Ok(mut stream) => {
                        let connected_at = Instant::now();
                        let mut backoff_reset_for_conn = false;
                        queue.push_wakeup(Wakeup::SseConnected);

                        let mut disconnect_reason = "stream closed by relay".to_owned();
                        let mut allow_immediate_probe = false;

                        loop {
                            if stop.load(Ordering::Acquire) {
                                return;
                            }
                            if !backoff_reset_for_conn && connected_at.elapsed() >= stable_threshold
                            {
                                backoff_state.reset_reconnect_backoff();
                                used_immediate_retry = false;
                                backoff_reset_for_conn = true;
                            }
                            match stream.next_event(SSE_NEXT_EVENT_SLICE, &stop) {
                                Ok(RelaySseEvent::Snapshot { notification, .. }) => {
                                    if notification.machine_id != local_machine_id {
                                        queue.push_wakeup(Wakeup::SnapshotHint(notification));
                                    }
                                }
                                Ok(RelaySseEvent::Resync { .. }) => {
                                    queue.request_full_pull();
                                }
                                Ok(RelaySseEvent::Keepalive | RelaySseEvent::Timeout) => {}
                                Ok(RelaySseEvent::Closed) => {
                                    if stop.load(Ordering::Acquire) {
                                        return;
                                    }
                                    if connected_at.elapsed() >= stable_threshold {
                                        backoff_state.reset_reconnect_backoff();
                                        used_immediate_retry = false;
                                    }
                                    if !used_immediate_retry {
                                        used_immediate_retry = true;
                                        allow_immediate_probe = true;
                                    }
                                    break;
                                }
                                Err(ArlogError::RelayForbidden { reason }) => {
                                    queue.set_fatal_revoked(sanitize_server_text(&reason));
                                    return;
                                }
                                Err(err) => {
                                    if stop.load(Ordering::Acquire) {
                                        return;
                                    }
                                    disconnect_reason = sanitize_server_text(&err.to_string());
                                    break;
                                }
                            }
                        }

                        if stop.load(Ordering::Acquire) {
                            return;
                        }
                        if allow_immediate_probe {
                            continue;
                        }
                        let delay = backoff_state.next_reconnect_delay();
                        queue.push_wakeup(Wakeup::SseDisconnected {
                            reason: disconnect_reason,
                            retry_in_ms: u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        });
                        sleep_interruptible(delay, &stop);
                    }
                    Err(ArlogError::RelayForbidden { reason }) => {
                        queue.set_fatal_revoked(sanitize_server_text(&reason));
                        return;
                    }
                    Err(err) => {
                        if stop.load(Ordering::Acquire) {
                            return;
                        }
                        let delay = backoff_state.next_reconnect_delay();
                        let reason = sanitize_server_text(&format!(
                            "connect to {remote_label} failed: {err}"
                        ));
                        queue.push_wakeup(Wakeup::SseDisconnected {
                            reason,
                            retry_in_ms: u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
                        });
                        sleep_interruptible(delay, &stop);
                    }
                }
            }
        })
        .map_err(|source| ArlogError::Io {
            context: "spawn relay SSE watcher thread",
            source,
        })
}

fn sleep_interruptible(delay: Duration, stop: &AtomicBool) {
    let deadline = Instant::now() + delay;
    let slice = Duration::from_millis(RELAY_CLIENT_IO_POLL_MS);
    while !stop.load(Ordering::Acquire) {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        thread::sleep(deadline.saturating_duration_since(now).min(slice));
    }
}

fn is_fatal_local_integrity_error(err: &ArlogError) -> bool {
    matches!(
        err,
        ArlogError::CorruptLedger { .. }
            | ArlogError::HashChainMismatch { .. }
            | ArlogError::NotInitialized
            | ArlogError::BranchHalted { .. }
            | ArlogError::SyncBundleInvalid { .. }
    )
}

fn verify_local_machine_active(
    machines: &MachineRegistry,
    local_mid: &str,
    signer: &Ed25519EventSigner,
) -> Result<(), ArlogError> {
    match machines.machines.get(local_mid) {
        None => Err(ArlogError::SignatureVerificationFailed {
            seq: None,
            machine_id: local_mid.to_owned(),
            reason:
                "local machine is not enrolled in .arlog/machines.json (run `arlog machine init`)"
                    .to_owned(),
        }),
        Some(rec) if rec.is_revoked() => Err(ArlogError::MachineAlreadyRevoked {
            machine_id: local_mid.to_owned(),
        }),
        Some(rec) if rec.key_id != signer.key_id() || rec.public_key != signer.public_key_b64() => {
            Err(ArlogError::KeystoreCryptoError {
                context: "verify local signing identity",
                reason: format!(
                    "local device key for `{local_mid}` does not match .arlog/machines.json"
                ),
            })
        }
        Some(_) => Ok(()),
    }
}

fn classify_peer_quarantine_reason(err: &ArlogError) -> QuarantineReason {
    match err {
        ArlogError::MachineAlreadyRevoked { .. } => QuarantineReason::PeerRevoked,
        ArlogError::SignatureVerificationFailed { .. } => QuarantineReason::SignatureInvalid,
        ArlogError::SyncCryptoError { .. } => QuarantineReason::DecryptFailed,
        ArlogError::HashChainMismatch { .. }
        | ArlogError::CorruptLedger { .. }
        | ArlogError::BranchNotFound { .. } => QuarantineReason::ChainInvalid,
        ArlogError::SyncConflict { .. } => QuarantineReason::SyncConflict,
        _ => QuarantineReason::BundleInvalid,
    }
}

fn emit_record<WOut: Write, WErr: Write>(
    record: &WatchEventRecord,
    json_mode: bool,
    stdout: &mut WOut,
    stderr: &mut WErr,
) -> Result<EmitStatus, ArlogError> {
    if json_mode {
        let line = serde_json::to_string(record).map_err(|source| ArlogError::Serialization {
            context: "serialize watch event JSON",
            source,
        })?;
        let status = write_line_checked(stdout, &line)?;
        if let WatchEventRecord::PeerQuarantined { peer, .. } = record {
            let _ = writeln!(
                stderr,
                "SECURITY ALERT [QUARANTINED peer={} reason={} sha={}]: {}",
                peer.machine_id,
                peer.reason.as_str(),
                short_sha(&peer.blake3_hex),
                peer.detail
            );
            let _ = stderr.flush();
        } else if let WatchEventRecord::FatalRevoked { remote, detail, .. } = record {
            let _ = writeln!(
                stderr,
                "SECURITY ALERT [LOCAL MACHINE REVOKED on {remote}]: {detail}"
            );
            let _ = stderr.flush();
        }
        return Ok(status);
    }

    match record {
        WatchEventRecord::Started {
            ts,
            remote,
            workspace_id,
            machine_id,
            fallback_poll_secs,
        } => write_line_checked(
            stdout,
            &format!(
                "[{ts}] WATCHING relay {remote} (workspace: {workspace_id}, machine: {machine_id}, fallback: {fallback_poll_secs}s)"
            ),
        ),
        WatchEventRecord::SseConnected { ts, remote } => {
            write_line_checked(stdout, &format!("[{ts}] CONNECTED SSE stream {remote}"))
        }
        WatchEventRecord::SseDisconnected {
            ts,
            remote,
            reason,
            retry_in_ms,
        } => {
            let _ = writeln!(
                stderr,
                "[{ts}] warning: SSE stream {remote} disconnected ({reason}); reconnecting in {retry_in_ms}ms"
            );
            let _ = stderr.flush();
            Ok(EmitStatus::Ok)
        }
        WatchEventRecord::Pushed {
            ts,
            machine_id,
            bundle_id,
            commit_oid,
            bytes,
            events,
            ..
        } => write_line_checked(
            stdout,
            &format!(
                "[{ts}] PUSHED {machine_id} bundle {bundle_id} ({bytes} B, {events} events, sha={})",
                short_sha(commit_oid)
            ),
        ),
        WatchEventRecord::Pulled {
            ts,
            peer_machine_id,
            bundle_id,
            commit_oid,
            applied,
            auto_forked,
            machines_changed,
            ..
        } => {
            let verb = if *auto_forked {
                "PULLED (AUTO-FORKED)"
            } else if *applied {
                "PULLED"
            } else {
                "UP-TO-DATE"
            };
            write_line_checked(
                stdout,
                &format!(
                    "[{ts}] {verb} peer {peer_machine_id} bundle {bundle_id} (sha={}, machines_changed={machines_changed})",
                    short_sha(commit_oid)
                ),
            )
        }
        WatchEventRecord::PeerQuarantined { ts, peer } => {
            let _ = writeln!(
                stderr,
                "[{ts}] SECURITY ALERT [QUARANTINED peer={} reason={} sha={}]: {}",
                peer.machine_id,
                peer.reason.as_str(),
                short_sha(&peer.blake3_hex),
                peer.detail
            );
            let _ = stderr.flush();
            Ok(EmitStatus::Ok)
        }
        WatchEventRecord::PeerCleared {
            ts,
            machine_id,
            reason,
        } => write_line_checked(
            stdout,
            &format!("[{ts}] CLEARED quarantine for peer {machine_id} ({reason})"),
        ),
        WatchEventRecord::TransientError {
            ts,
            context,
            detail,
        } => {
            let _ = writeln!(stderr, "[{ts}] warning ({context}): {detail}");
            let _ = stderr.flush();
            Ok(EmitStatus::Ok)
        }
        WatchEventRecord::FatalRevoked {
            ts, remote, detail, ..
        } => {
            let _ = writeln!(
                stderr,
                "[{ts}] SECURITY ALERT [LOCAL MACHINE REVOKED on {remote}]: {detail}"
            );
            let _ = stderr.flush();
            Ok(EmitStatus::Ok)
        }
        WatchEventRecord::Stopped {
            ts,
            pushes,
            pulls_applied,
            peers_quarantined,
            sse_reconnects,
        } => write_line_checked(
            stdout,
            &format!(
                "[{ts}] STOPPED watch (pushes={pushes}, pulls_applied={pulls_applied}, quarantined={peers_quarantined}, sse_reconnects={sse_reconnects})"
            ),
        ),
    }
}

fn write_line_checked<W: Write>(out: &mut W, line: &str) -> Result<EmitStatus, ArlogError> {
    match writeln!(out, "{line}").and_then(|()| out.flush()) {
        Ok(()) => Ok(EmitStatus::Ok),
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => Ok(EmitStatus::BrokenPipe),
        Err(source) => Err(ArlogError::Io {
            context: "write sync watch output",
            source,
        }),
    }
}

fn short_sha(sha: &str) -> &str {
    sha.get(..12).unwrap_or(sha)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_notif(mid: &str, seq: u64) -> RelayNotification {
        RelayNotification {
            workspace_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
            machine_id: mid.to_owned(),
            snapshot_seq: seq,
            bundle_id: format!("01ARZ3NDEKTSV4RRFFQ69G5F{seq:02}"),
            size_bytes: 128,
            blake3_hex: "a".repeat(64),
            updated_at: "2026-12-10T00:00:00Z".to_owned(),
        }
    }

    #[test]
    fn wakeup_queue_bounds_hint_flood_and_preserves_fatal_revoked() {
        let q = WatchWakeupQueue::default();
        for i in 1..=(MAX_WATCH_QUEUE_EVENTS as u64 + 32) {
            q.push_wakeup(Wakeup::SnapshotHint(sample_notif("peer-a", i)));
        }
        q.set_fatal_revoked("revoked".to_owned());

        let stop = AtomicBool::new(false);
        let (items, full_pull, fatal) = q.wait_and_drain(Duration::from_millis(10), &stop);
        assert!(items.len() <= MAX_WATCH_QUEUE_EVENTS);
        assert!(
            full_pull,
            "overflowing hint flood must collapse to full_pull"
        );
        assert_eq!(fatal.as_deref(), Some("revoked"));
    }
}
