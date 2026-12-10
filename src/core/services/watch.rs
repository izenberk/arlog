use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use crate::core::domain::{
    DEFAULT_WATCH_DEBOUNCE_MAX_MS, DEFAULT_WATCH_DEBOUNCE_QUIET_MS, DEFAULT_WATCH_RECONNECT_MAX_MS,
    DEFAULT_WATCH_RECONNECT_MIN_MS, MAX_WATCH_DEBOUNCE_MAX_MS, MAX_WATCH_DEBOUNCE_QUIET_MS,
    MAX_WATCH_QUARANTINED_PEERS, MAX_WATCH_RECONNECT_MAX_MS, MAX_WATCH_RECONNECT_MIN_MS,
    MIN_WATCH_DEBOUNCE_QUIET_MS, MIN_WATCH_RECONNECT_MIN_MS, QuarantineReason, QuarantinedPeer,
};
use crate::error::ArlogError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DebouncePolicy {
    pub quiet: Duration,
    pub max_coalesce: Duration,
}

impl Default for DebouncePolicy {
    fn default() -> Self {
        Self {
            quiet: Duration::from_millis(DEFAULT_WATCH_DEBOUNCE_QUIET_MS),
            max_coalesce: Duration::from_millis(DEFAULT_WATCH_DEBOUNCE_MAX_MS),
        }
    }
}

impl DebouncePolicy {
    pub fn validate(&self) -> Result<(), ArlogError> {
        let min_q = Duration::from_millis(MIN_WATCH_DEBOUNCE_QUIET_MS);
        let max_q = Duration::from_millis(MAX_WATCH_DEBOUNCE_QUIET_MS);
        let max_c = Duration::from_millis(MAX_WATCH_DEBOUNCE_MAX_MS);
        if self.quiet < min_q || self.quiet > max_q {
            return Err(ArlogError::InvalidInput {
                field: "debounce_quiet",
                reason: "debounce quiet window must be between 50ms and 30s",
            });
        }
        if self.max_coalesce < self.quiet || self.max_coalesce > max_c {
            return Err(ArlogError::InvalidInput {
                field: "debounce_max",
                reason: "debounce max coalescing window must be between debounce_quiet and 60s",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackoffPolicy {
    pub min: Duration,
    pub max: Duration,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            min: Duration::from_millis(DEFAULT_WATCH_RECONNECT_MIN_MS),
            max: Duration::from_millis(DEFAULT_WATCH_RECONNECT_MAX_MS),
        }
    }
}

impl BackoffPolicy {
    pub fn validate(&self) -> Result<(), ArlogError> {
        let min_lo = Duration::from_millis(MIN_WATCH_RECONNECT_MIN_MS);
        let min_hi = Duration::from_millis(MAX_WATCH_RECONNECT_MIN_MS);
        let max_hi = Duration::from_millis(MAX_WATCH_RECONNECT_MAX_MS);
        if self.min < min_lo || self.min > min_hi {
            return Err(ArlogError::InvalidInput {
                field: "reconnect_min",
                reason: "reconnect min backoff must be between 50ms and 30s",
            });
        }
        if self.max < self.min || self.max > max_hi {
            return Err(ArlogError::InvalidInput {
                field: "reconnect_max",
                reason: "reconnect max backoff must be between reconnect_min and 300s",
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DebounceState {
    Idle,
    Pending {
        first_dirty_at: Instant,
        last_dirty_at: Instant,
    },
}

/// Pure, synchronous state machine for `arlog sync watch`:
/// - Local write coalescing debounce (`quiet` / `max_coalesce`)
/// - Bounded per-peer quarantine table (`<= 32` peers) keyed by `(machine_id, blake3_hex)`
/// - Capped exponential SSE reconnect backoff (`min -> max`)
#[derive(Debug, Clone)]
pub struct WatchState {
    debounce_policy: DebouncePolicy,
    debounce: DebounceState,
    backoff_policy: BackoffPolicy,
    current_backoff: Duration,
    quarantine: BTreeMap<String, QuarantinedPeer>,
}

impl WatchState {
    pub fn new(debounce: DebouncePolicy, backoff: BackoffPolicy) -> Self {
        Self {
            debounce_policy: debounce,
            debounce: DebounceState::Idle,
            backoff_policy: backoff,
            current_backoff: backoff.min,
            quarantine: BTreeMap::new(),
        }
    }

    pub fn note_local_change(&mut self, now: Instant) {
        match self.debounce {
            DebounceState::Idle => {
                self.debounce = DebounceState::Pending {
                    first_dirty_at: now,
                    last_dirty_at: now,
                };
            }
            DebounceState::Pending { first_dirty_at, .. } => {
                self.debounce = DebounceState::Pending {
                    first_dirty_at,
                    last_dirty_at: now,
                };
            }
        }
    }

    pub fn is_push_pending(&self) -> bool {
        matches!(self.debounce, DebounceState::Pending { .. })
    }

    pub fn clear_pending_push(&mut self) {
        self.debounce = DebounceState::Idle;
    }

    /// Returns `true` and transitions back to `Idle` when either the quiet window
    /// or maximum coalescing window has elapsed.
    pub fn poll_push_due(&mut self, now: Instant) -> bool {
        let DebounceState::Pending {
            first_dirty_at,
            last_dirty_at,
        } = self.debounce
        else {
            return false;
        };
        let quiet_elapsed = now.saturating_duration_since(last_dirty_at);
        let total_elapsed = now.saturating_duration_since(first_dirty_at);
        if quiet_elapsed >= self.debounce_policy.quiet
            || total_elapsed >= self.debounce_policy.max_coalesce
        {
            self.debounce = DebounceState::Idle;
            true
        } else {
            false
        }
    }

    /// Records a bad peer snapshot in the bounded in-memory quarantine table.
    /// Returns `true` if this `(machine_id, blake3_hex)` was newly quarantined or replaced
    /// a different digest (caller should emit a prominent security alert).
    /// Returns `false` if this exact digest was already quarantined or the table is at capacity
    /// (`MAX_WATCH_QUARANTINED_PEERS = 32`) for a new key.
    pub fn quarantine_peer(&mut self, entry: QuarantinedPeer) -> bool {
        if let Some(existing) = self.quarantine.get(&entry.machine_id)
            && existing.blake3_hex == entry.blake3_hex
            && existing.reason == entry.reason
        {
            return false;
        }
        if !self.quarantine.contains_key(&entry.machine_id)
            && self.quarantine.len() >= MAX_WATCH_QUARANTINED_PEERS
        {
            return false;
        }
        self.quarantine.insert(entry.machine_id.clone(), entry);
        true
    }

    pub fn is_peer_quarantined(&self, machine_id: &str, blake3_hex: &str) -> bool {
        self.quarantine
            .get(machine_id)
            .is_some_and(|entry| entry.blake3_hex == blake3_hex)
    }

    pub fn clear_peer_quarantine(&mut self, machine_id: &str) -> bool {
        self.quarantine.remove(machine_id).is_some()
    }

    /// Prunes quarantined entries for machine IDs no longer present on the relay,
    /// preventing stale peers from saturating `MAX_WATCH_QUARANTINED_PEERS (32)`.
    pub fn prune_absent_peers(&mut self, active_machine_ids: &BTreeSet<String>) -> usize {
        let before = self.quarantine.len();
        self.quarantine
            .retain(|mid, _| active_machine_ids.contains(mid));
        before.saturating_sub(self.quarantine.len())
    }

    /// Clears `PeerUntrusted` quarantine entries when local `.arlog/machines.json` changes
    /// (e.g., after `arlog machine trust`), returning the sorted machine IDs cleared.
    pub fn clear_untrusted_quarantines(&mut self) -> Vec<String> {
        let to_clear: Vec<String> = self
            .quarantine
            .iter()
            .filter(|(_, entry)| entry.reason == QuarantineReason::PeerUntrusted)
            .map(|(mid, _)| mid.clone())
            .collect();
        for mid in &to_clear {
            self.quarantine.remove(mid);
        }
        to_clear
    }

    pub fn quarantined_peers(&self) -> &BTreeMap<String, QuarantinedPeer> {
        &self.quarantine
    }

    /// Returns the delay to wait before the next reconnect attempt, doubling from `min` up to `max`.
    pub fn next_reconnect_delay(&mut self) -> Duration {
        let delay = self.current_backoff.min(self.backoff_policy.max);
        let doubled = self.current_backoff.saturating_mul(2);
        self.current_backoff = doubled.min(self.backoff_policy.max);
        delay
    }

    pub fn reset_reconnect_backoff(&mut self) {
        self.current_backoff = self.backoff_policy.min;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(mid: &str, sha: &str, reason: QuarantineReason) -> QuarantinedPeer {
        QuarantinedPeer {
            machine_id: mid.to_owned(),
            blake3_hex: sha.to_owned(),
            snapshot_seq: Some(1),
            reason,
            detail: "test reason".to_owned(),
        }
    }

    #[test]
    fn debounce_fires_after_quiet_window() {
        let mut st = WatchState::new(DebouncePolicy::default(), BackoffPolicy::default());
        let t0 = Instant::now();
        assert!(!st.poll_push_due(t0));
        st.note_local_change(t0);
        assert!(st.is_push_pending());
        assert!(!st.poll_push_due(t0 + Duration::from_millis(1_999)));
        assert!(st.poll_push_due(t0 + Duration::from_millis(2_000)));
        assert!(!st.is_push_pending());
        assert!(!st.poll_push_due(t0 + Duration::from_millis(5_000)));
    }

    #[test]
    fn debounce_forces_push_at_max_coalesce_under_continuous_writes() {
        let mut st = WatchState::new(DebouncePolicy::default(), BackoffPolicy::default());
        let t0 = Instant::now();
        st.note_local_change(t0);

        // Continuous writes every 500ms never satisfy 2s quiet window,
        // but MUST fire at 10s max_coalesce.
        for step in 1..20 {
            let t = t0 + Duration::from_millis(step * 500);
            assert!(!st.poll_push_due(t), "should not fire early at step {step}");
            st.note_local_change(t);
        }
        let t10 = t0 + Duration::from_secs(10);
        assert!(st.poll_push_due(t10));
        assert!(!st.is_push_pending());
    }

    #[test]
    fn reconnect_backoff_doubles_to_cap_and_resets() {
        let mut st = WatchState::new(DebouncePolicy::default(), BackoffPolicy::default());
        assert_eq!(st.next_reconnect_delay(), Duration::from_secs(1));
        assert_eq!(st.next_reconnect_delay(), Duration::from_secs(2));
        assert_eq!(st.next_reconnect_delay(), Duration::from_secs(4));
        assert_eq!(st.next_reconnect_delay(), Duration::from_secs(8));
        assert_eq!(st.next_reconnect_delay(), Duration::from_secs(16));
        assert_eq!(st.next_reconnect_delay(), Duration::from_secs(30));
        assert_eq!(st.next_reconnect_delay(), Duration::from_secs(30));

        st.reset_reconnect_backoff();
        assert_eq!(st.next_reconnect_delay(), Duration::from_secs(1));
    }

    #[test]
    fn quarantine_deduplicates_clears_untrusted_and_enforces_32_cap() {
        let mut st = WatchState::new(DebouncePolicy::default(), BackoffPolicy::default());
        let sha_a = "a".repeat(64);
        let sha_b = "b".repeat(64);

        assert!(st.quarantine_peer(sample_entry(
            "peer-1",
            &sha_a,
            QuarantineReason::PeerUntrusted
        )));
        assert!(!st.quarantine_peer(sample_entry(
            "peer-1",
            &sha_a,
            QuarantineReason::PeerUntrusted
        )));
        assert!(st.is_peer_quarantined("peer-1", &sha_a));
        assert!(!st.is_peer_quarantined("peer-1", &sha_b));

        // New digest replaces existing entry and returns true (new alert).
        assert!(st.quarantine_peer(sample_entry(
            "peer-1",
            &sha_b,
            QuarantineReason::SignatureInvalid
        )));
        assert!(st.is_peer_quarantined("peer-1", &sha_b));

        // PeerUntrusted entries clear on machines.json change, others stay.
        assert!(st.quarantine_peer(sample_entry(
            "peer-2",
            &sha_a,
            QuarantineReason::PeerUntrusted
        )));
        let cleared = st.clear_untrusted_quarantines();
        assert_eq!(cleared, vec!["peer-2".to_owned()]);
        assert!(!st.is_peer_quarantined("peer-2", &sha_a));
        assert!(st.is_peer_quarantined("peer-1", &sha_b));

        // Fill up to MAX_WATCH_QUARANTINED_PEERS (32) and verify 33rd is rejected.
        for i in 2..=MAX_WATCH_QUARANTINED_PEERS {
            assert!(st.quarantine_peer(sample_entry(
                &format!("peer-{i}"),
                &sha_a,
                QuarantineReason::BundleInvalid
            )));
        }
        assert_eq!(st.quarantined_peers().len(), MAX_WATCH_QUARANTINED_PEERS);
        assert!(!st.quarantine_peer(sample_entry(
            "peer-overflow",
            &sha_a,
            QuarantineReason::BundleInvalid
        )));

        // Pruning absent peers frees capacity cleanly.
        let mut active = BTreeSet::new();
        active.insert("peer-1".to_owned());
        let pruned = st.prune_absent_peers(&active);
        assert_eq!(pruned, MAX_WATCH_QUARANTINED_PEERS - 1);
        assert_eq!(st.quarantined_peers().len(), 1);
        assert!(st.quarantine_peer(sample_entry(
            "peer-overflow",
            &sha_a,
            QuarantineReason::BundleInvalid
        )));
    }
}
