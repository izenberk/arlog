use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use ulid::Ulid;

use crate::core::ports::Clock;

const MAX_ULID_TIMESTAMP_MS: u64 = (1u64 << 48) - 1;

struct MonotonicUlidState {
    last: Option<Ulid>,
}

pub struct SystemClock {
    state: Mutex<MonotonicUlidState>,
}

impl SystemClock {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(MonotonicUlidState { last: None }),
        }
    }

    pub fn new_ulid_at(&self, now: SystemTime) -> String {
        let now_ms = system_time_to_ulid_ms(now);
        let mut guard = self.state.lock();

        let next = match guard.last {
            Some(prev) if now_ms <= prev.timestamp_ms() => {
                if let Some(incremented) = prev.increment() {
                    incremented
                } else {
                    let next_ms = prev
                        .timestamp_ms()
                        .saturating_add(1)
                        .min(MAX_ULID_TIMESTAMP_MS);
                    Ulid::from_parts(next_ms, 0)
                }
            }
            _ => Ulid::from_parts(now_ms, Ulid::new().random()),
        };

        guard.last = Some(next);
        next.to_string()
    }
}

fn system_time_to_ulid_ms(ts: SystemTime) -> u64 {
    ts.duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(MAX_ULID_TIMESTAMP_MS))
        .unwrap_or(0)
        .min(MAX_ULID_TIMESTAMP_MS)
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn new_ulid(&self) -> String {
        self.new_ulid_at(SystemTime::now())
    }

    fn utc_rfc3339(&self) -> String {
        let now = OffsetDateTime::now_utc();
        let whole_secs = now.replace_nanosecond(0).unwrap_or(now);
        whole_secs
            .format(&Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_owned())
    }

    fn unix_secs(&self) -> u64 {
        u64::try_from(OffsetDateTime::now_utc().unix_timestamp()).unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use ulid::Ulid;

    use super::*;

    #[test]
    fn rt_med1_overflow_boundary_under_clock_regression_remains_strictly_monotonic() {
        let clock = SystemClock::new();
        let ts_ms: u64 = 1_761_056_415_000;
        let max_random: u128 = (1u128 << 80) - 1;
        let seeded = Ulid::from_parts(ts_ms, max_random);
        clock.state.lock().last = Some(seeded);

        // Regressed wall clock (10s behind) while previous random bits are maxed out.
        let regressed = UNIX_EPOCH + Duration::from_millis(ts_ms - 10_000);
        let next_str = clock.new_ulid_at(regressed);
        let next = Ulid::from_string(&next_str).expect("valid ULID");

        assert!(next > seeded, "expected {next} > {seeded}");
        assert_eq!(next.timestamp_ms(), ts_ms + 1);
    }
}
