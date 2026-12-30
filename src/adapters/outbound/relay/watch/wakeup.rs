use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};

use crate::adapters::outbound::SystemClock;
use crate::core::domain::{MAX_WATCH_QUEUE_EVENTS, RELAY_CLIENT_IO_POLL_MS, RelayNotification};
use crate::core::services::{BackoffPolicy, DebouncePolicy, WatchState};
use crate::error::ArlogError;

use super::super::http_client::sanitize_server_text;
use super::super::sse::RelaySseEvent;
use super::super::transport::RelaySyncTransport;
use super::{SSE_NEXT_EVENT_SLICE, SSE_STABLE_UPTIME_MAX_SECS, SSE_STABLE_UPTIME_MIN_MS};

#[derive(Debug)]
pub(super) enum Wakeup {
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
pub(super) struct WatchWakeupQueue {
    mu: Mutex<WakeupQueueInner>,
    cv: Condvar,
}

impl WatchWakeupQueue {
    pub(super) fn push_wakeup(&self, wakeup: Wakeup) {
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

    pub(super) fn request_full_pull(&self) {
        let mut inner = self.mu.lock();
        inner.full_pull_pending = true;
        self.cv.notify_one();
    }

    pub(super) fn set_fatal_revoked(&self, reason: String) {
        let mut inner = self.mu.lock();
        if inner.fatal_revoked.is_none() {
            inner.fatal_revoked = Some(reason);
        }
        self.cv.notify_all();
    }

    pub(super) fn wake_all(&self) {
        let _guard = self.mu.lock();
        self.cv.notify_all();
    }

    pub(super) fn wait_and_drain(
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

pub(super) struct SseThreadGuard {
    pub(super) stop: Arc<AtomicBool>,
    pub(super) queue: Arc<WatchWakeupQueue>,
    pub(super) handle: Option<JoinHandle<()>>,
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

pub(super) fn spawn_sse_reader(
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
