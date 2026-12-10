use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex};

use crate::core::domain::{
    MAX_RELAY_MACHINES_PER_WORKSPACE, MAX_RELAY_SSE_RING_EVENTS, MAX_RELAY_WORKSPACES,
    RelayNotification,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubWaitOutcome {
    Events(Vec<(u64, RelayNotification)>),
    Lagged,
    Revoked,
    Heartbeat,
    Shutdown,
}

#[derive(Debug)]
struct WorkspaceHubState {
    next_seq: u64,
    ring: VecDeque<(u64, RelayNotification)>,
    last_slot_seq: BTreeMap<String, u64>,
    revoked_machines: BTreeSet<String>,
}

impl Default for WorkspaceHubState {
    fn default() -> Self {
        Self {
            next_seq: 1,
            ring: VecDeque::with_capacity(MAX_RELAY_SSE_RING_EVENTS.min(16)),
            last_slot_seq: BTreeMap::new(),
            revoked_machines: BTreeSet::new(),
        }
    }
}

#[derive(Debug, Default)]
struct HubInner {
    shutdown: bool,
    workspaces: BTreeMap<String, WorkspaceHubState>,
}

/// Bounded per-workspace fan-out hub for SSE live notifications and instant revocation eviction.
#[derive(Debug, Default)]
pub struct RelayEventHub {
    state: Mutex<HubInner>,
    notify: Condvar,
}

impl RelayEventHub {
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot the current latest sequence cursor for `workspace_id` without allocating state.
    pub fn current_cursor(&self, workspace_id: &str) -> u64 {
        let guard = self.state.lock();
        guard
            .workspaces
            .get(workspace_id)
            .map(|ws| ws.next_seq.saturating_sub(1))
            .unwrap_or(0)
    }

    /// Publish a committed snapshot notification to all SSE subscribers in the workspace.
    /// Suppresses stale out-of-order notifications (`snapshot_seq <= last_published`) for a slot.
    pub fn publish_snapshot(&self, notification: RelayNotification) {
        self.publish_snapshots(std::iter::once(notification));
    }

    /// Atomically publish a batch of snapshot notifications under a single lock acquisition.
    pub fn publish_snapshots(&self, notifications: impl IntoIterator<Item = RelayNotification>) {
        let mut any_published = false;
        {
            let mut guard = self.state.lock();
            for notification in notifications {
                if !guard.workspaces.contains_key(&notification.workspace_id)
                    && guard.workspaces.len() >= MAX_RELAY_WORKSPACES
                {
                    continue;
                }
                let ws = guard
                    .workspaces
                    .entry(notification.workspace_id.clone())
                    .or_default();
                if let Some(&prev_slot_seq) = ws.last_slot_seq.get(&notification.machine_id) {
                    if notification.snapshot_seq <= prev_slot_seq {
                        continue;
                    }
                    ws.last_slot_seq
                        .insert(notification.machine_id.clone(), notification.snapshot_seq);
                    Self::push_ring_event(ws, notification);
                    any_published = true;
                } else {
                    if ws.last_slot_seq.len() < MAX_RELAY_MACHINES_PER_WORKSPACE {
                        ws.last_slot_seq
                            .insert(notification.machine_id.clone(), notification.snapshot_seq);
                    }
                    Self::push_ring_event(ws, notification);
                    any_published = true;
                }
            }
        }
        if any_published {
            self.notify.notify_all();
        }
    }

    fn push_ring_event(ws: &mut WorkspaceHubState, notification: RelayNotification) {
        let seq = ws.next_seq;
        ws.next_seq = ws.next_seq.saturating_add(1);
        if ws.ring.len() >= MAX_RELAY_SSE_RING_EVENTS {
            ws.ring.pop_front();
        }
        ws.ring.push_back((seq, notification));
    }

    /// Record a monotonic machine revocation and immediately wake all SSE subscribers.
    pub fn publish_revocation(&self, workspace_id: &str, machine_id: &str) {
        {
            let mut guard = self.state.lock();
            if !guard.workspaces.contains_key(workspace_id)
                && guard.workspaces.len() >= MAX_RELAY_WORKSPACES
            {
                return;
            }
            let ws = guard.workspaces.entry(workspace_id.to_owned()).or_default();
            if ws.revoked_machines.len() < MAX_RELAY_MACHINES_PER_WORKSPACE {
                ws.revoked_machines.insert(machine_id.to_owned());
            }
        }
        self.notify.notify_all();
    }

    /// Signal graceful shutdown and wake all waiting SSE subscribers immediately.
    pub fn shutdown(&self) {
        {
            let mut guard = self.state.lock();
            guard.shutdown = true;
        }
        self.notify.notify_all();
    }

    /// Block until new events arrive after `*cursor`, the subscriber lags past the ring buffer,
    /// `self_machine_id` is revoked, `timeout` elapses (heartbeat), or shutdown is signaled.
    pub fn wait_next(
        &self,
        workspace_id: &str,
        self_machine_id: Option<&str>,
        cursor: &mut u64,
        timeout: Duration,
        stop: &AtomicBool,
    ) -> HubWaitOutcome {
        let deadline = Instant::now().checked_add(timeout);
        let mut guard = self.state.lock();

        loop {
            if guard.shutdown || stop.load(Ordering::Acquire) {
                return HubWaitOutcome::Shutdown;
            }

            if let Some(ws) = guard.workspaces.get(workspace_id) {
                if let Some(mid) = self_machine_id
                    && ws.revoked_machines.contains(mid)
                {
                    return HubWaitOutcome::Revoked;
                }

                let latest_seq = ws.next_seq.saturating_sub(1);
                if latest_seq > *cursor {
                    let oldest_seq = ws.ring.front().map(|(s, _)| *s).unwrap_or(ws.next_seq);
                    if cursor.saturating_add(1) < oldest_seq {
                        *cursor = latest_seq;
                        return HubWaitOutcome::Lagged;
                    }
                    let mut batch = Vec::new();
                    for (seq, notif) in &ws.ring {
                        if *seq > *cursor {
                            batch.push((*seq, notif.clone()));
                        }
                    }
                    *cursor = latest_seq;
                    return HubWaitOutcome::Events(batch);
                }
            }

            match deadline {
                Some(dl) => {
                    let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                        return HubWaitOutcome::Heartbeat;
                    };
                    if rem.is_zero() {
                        return HubWaitOutcome::Heartbeat;
                    }
                    let _ = self.notify.wait_for(&mut guard, rem);
                }
                None => {
                    // `Duration` overflowed `Instant`: wait in bounded 1s slices without panicking.
                    let _ = self.notify.wait_for(&mut guard, Duration::from_secs(1));
                }
            }
        }
    }
}
