use std::collections::{BTreeMap, BTreeSet};
use std::io;

use serde::Serialize;

use crate::core::domain::{
    AUDIT_STALE_TASK_EVENT_LAG, Event, EventDetail, ProofStage, SessionState, TaskStatus,
    VERIFIER_ACTOR,
};

use super::{EventKind, event_task_name};

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LedgerStats {
    pub session_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_session: Option<String>,
    pub branch: String,
    pub halted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub halt_reason: Option<String>,
    pub last_seq: u64,
    pub total_events: usize,
    pub total_serialized_bytes: u64,
    pub by_type: Vec<EventTypeStat>,
    pub tasks: TaskStats,
    pub proofs: ProofStats,
    pub handoff: HandoffBudgetStat,
    pub session_md: SessionMdStat,
    pub actors: Vec<String>,
    pub models: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EventTypeStat {
    pub event_type: EventKind,
    pub count: usize,
    pub bytes: u64,
    pub pct_events: f64,
    pub pct_bytes: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TaskStats {
    pub total: usize,
    pub pending: usize,
    pub in_progress: usize,
    pub blocked: usize,
    pub failed: usize,
    pub completed: usize,
    pub cancelled: usize,
    pub completion_rate_pct: f64,
    pub stale_open: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProofStats {
    pub total: usize,
    pub green: usize,
    pub red: usize,
    pub failure_rate_pct: f64,
    pub os_verified: usize,
    pub unverified: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avg_duration_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HandoffBudgetStat {
    pub bytes: usize,
    pub max_bytes: usize,
    pub utilization_pct: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SessionMdStat {
    pub exists: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seq: Option<u64>,
    pub stale: bool,
}

struct ByteCounter(u64);

impl io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len() as u64);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialized_event_bytes(event: &Event) -> u64 {
    let mut counter = ByteCounter(0);
    if serde_json::to_writer(&mut counter, event).is_ok() {
        counter.0
    } else {
        0
    }
}

fn round_pct(numerator: u64, denominator: u64) -> f64 {
    if denominator == 0 {
        return 0.0;
    }
    ((numerator as f64 * 1000.0) / (denominator as f64)).round() / 10.0
}

pub(crate) fn compute_task_last_activity(
    state: &SessionState,
    events: &[Event],
) -> BTreeMap<String, u64> {
    let mut map: BTreeMap<String, u64> = BTreeMap::new();
    for (name, rec) in &state.tasks {
        let mut last = rec
            .last_updated_seq
            .max(rec.latest_proof_seq.unwrap_or(0))
            .max(rec.latest_rationale_seq.unwrap_or(0));
        if last == 0 {
            last = rec.last_failed_proof_seq.unwrap_or(0);
        }
        map.insert(name.clone(), last);
    }
    for ev in events {
        if let Some(task) = event_task_name(&ev.detail) {
            let entry = map.entry(task.to_owned()).or_insert(0);
            if ev.seq > *entry {
                *entry = ev.seq;
            }
        }
    }
    map
}

pub(crate) fn is_open_status(status: TaskStatus) -> bool {
    matches!(
        status,
        TaskStatus::Pending | TaskStatus::InProgress | TaskStatus::Blocked | TaskStatus::Failed
    )
}

pub(crate) fn is_task_stale(status: TaskStatus, task_last_seq: u64, branch_last_seq: u64) -> bool {
    is_open_status(status)
        && branch_last_seq >= AUDIT_STALE_TASK_EVENT_LAG
        && task_last_seq <= branch_last_seq.saturating_sub(AUDIT_STALE_TASK_EVENT_LAG)
}

pub fn compute_ledger_stats(
    state: &SessionState,
    events: &[Event],
    handoff_bytes: usize,
    handoff_max_bytes: usize,
    session_md_last_seq: Option<u64>,
) -> LedgerStats {
    let mut counts: BTreeMap<EventKind, (usize, u64)> = BTreeMap::new();
    for kind in EventKind::ALL {
        counts.insert(kind, (0, 0));
    }

    let mut total_bytes: u64 = 0;
    let mut proofs_total: usize = 0;
    let mut proofs_green: usize = 0;
    let mut proofs_red: usize = 0;
    let mut proofs_os_verified: usize = 0;
    let mut proofs_unverified: usize = 0;
    let mut duration_sum: u128 = 0;
    let mut duration_count: u64 = 0;
    let mut actors: BTreeSet<String> = BTreeSet::new();
    let mut models: BTreeSet<String> = BTreeSet::new();

    for ev in events {
        let kind = EventKind::of_detail(&ev.detail);
        let ev_bytes = serialized_event_bytes(ev);
        total_bytes = total_bytes.saturating_add(ev_bytes);
        if let Some((c, b)) = counts.get_mut(&kind) {
            *c = c.saturating_add(1);
            *b = b.saturating_add(ev_bytes);
        }

        if ev.actor != VERIFIER_ACTOR {
            actors.insert(ev.actor.clone());
        }
        if let Some(m) = &ev.model_id {
            models.insert(m.clone());
        }

        if let EventDetail::Proof {
            stage,
            verified_by_os,
            duration_ms,
            ..
        } = &ev.detail
        {
            proofs_total = proofs_total.saturating_add(1);
            match stage {
                ProofStage::Green => proofs_green = proofs_green.saturating_add(1),
                ProofStage::Red => proofs_red = proofs_red.saturating_add(1),
            }
            if *verified_by_os {
                proofs_os_verified = proofs_os_verified.saturating_add(1);
            } else {
                proofs_unverified = proofs_unverified.saturating_add(1);
            }
            if let Some(ms) = duration_ms {
                duration_sum = duration_sum.saturating_add(u128::from(*ms));
                duration_count = duration_count.saturating_add(1);
            }
        }
    }

    let total_events = events.len();
    let mut by_type: Vec<EventTypeStat> = EventKind::ALL
        .iter()
        .map(|&kind| {
            let (count, bytes) = counts.get(&kind).copied().unwrap_or((0, 0));
            EventTypeStat {
                event_type: kind,
                count,
                bytes,
                pct_events: round_pct(count as u64, total_events as u64),
                pct_bytes: round_pct(bytes, total_bytes),
            }
        })
        .collect();
    by_type.sort_by(|a, b| {
        b.bytes
            .cmp(&a.bytes)
            .then_with(|| b.count.cmp(&a.count))
            .then_with(|| a.event_type.cmp(&b.event_type))
    });

    let task_activity = compute_task_last_activity(state, events);
    let mut pending = 0usize;
    let mut in_progress = 0usize;
    let mut blocked = 0usize;
    let mut failed = 0usize;
    let mut completed = 0usize;
    let mut cancelled = 0usize;
    let mut stale_open = Vec::new();

    for (name, rec) in &state.tasks {
        match rec.status {
            TaskStatus::Pending => pending = pending.saturating_add(1),
            TaskStatus::InProgress => in_progress = in_progress.saturating_add(1),
            TaskStatus::Blocked => blocked = blocked.saturating_add(1),
            TaskStatus::Failed => failed = failed.saturating_add(1),
            TaskStatus::Completed => completed = completed.saturating_add(1),
            TaskStatus::Cancelled => cancelled = cancelled.saturating_add(1),
        }
        let last_act = task_activity.get(name).copied().unwrap_or(0);
        if is_task_stale(rec.status, last_act, state.last_seq) {
            stale_open.push(name.clone());
        }
    }

    let total_tasks = state.tasks.len();
    let avg_duration_ms = if duration_count > 0 {
        Some((duration_sum / u128::from(duration_count)) as u64)
    } else {
        None
    };

    LedgerStats {
        session_id: state.session_id.clone(),
        parent_session: state.parent_session.clone(),
        branch: state.branch.clone(),
        halted: state.halted,
        halt_reason: state.halt_reason.clone(),
        last_seq: state.last_seq,
        total_events,
        total_serialized_bytes: total_bytes,
        by_type,
        tasks: TaskStats {
            total: total_tasks,
            pending,
            in_progress,
            blocked,
            failed,
            completed,
            cancelled,
            completion_rate_pct: round_pct(completed as u64, total_tasks as u64),
            stale_open,
        },
        proofs: ProofStats {
            total: proofs_total,
            green: proofs_green,
            red: proofs_red,
            failure_rate_pct: round_pct(proofs_red as u64, proofs_total as u64),
            os_verified: proofs_os_verified,
            unverified: proofs_unverified,
            avg_duration_ms,
        },
        handoff: HandoffBudgetStat {
            bytes: handoff_bytes,
            max_bytes: handoff_max_bytes,
            utilization_pct: round_pct(handoff_bytes as u64, handoff_max_bytes as u64),
        },
        session_md: SessionMdStat {
            exists: session_md_last_seq.is_some(),
            last_seq: session_md_last_seq,
            stale: session_md_last_seq.is_some_and(|md_seq| md_seq < state.last_seq),
        },
        actors: actors.into_iter().collect(),
        models: models.into_iter().collect(),
    }
}
