//! When to try again.

use std::time::Duration;

const MINUTE: u64 = 60;
const HOUR: u64 = 3600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetrySchedule {
    /// The wait after the first, second, ... failed attempt.
    pub steps: Vec<Duration>,
    /// The wait once `steps` run out.
    pub then: Duration,
}

impl Default for RetrySchedule {
    /// 5m, 15m, 30m, 1h, 2h, 4h, then every 6h until the message expires.
    fn default() -> Self {
        Self {
            steps: [
                5 * MINUTE,
                15 * MINUTE,
                30 * MINUTE,
                HOUR,
                2 * HOUR,
                4 * HOUR,
            ]
            .into_iter()
            .map(Duration::from_secs)
            .collect(),
            then: Duration::from_secs(6 * HOUR),
        }
    }
}

impl RetrySchedule {
    /// The wait after `failures` failed attempts (1 after the first).
    pub fn delay(&self, failures: u32) -> Duration {
        let index = usize::try_from(failures.saturating_sub(1)).unwrap_or(usize::MAX);
        self.steps.get(index).copied().unwrap_or(self.then)
    }

    /// When to try next after a temporary failure at `now`, or `None` if
    /// the recipient has run out of time. The last attempt happens at
    /// `expires_at`, so a recipient is never given up early.
    pub fn next_attempt(&self, failures: u32, now: i64, expires_at: i64) -> Option<i64> {
        if now >= expires_at {
            return None;
        }
        let wait = i64::try_from(self.delay(failures).as_secs()).unwrap_or(i64::MAX);
        Some(now.saturating_add(wait.max(1)).min(expires_at))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_the_documented_schedule() {
        let schedule = RetrySchedule::default();
        let minutes: Vec<_> = (1..=9)
            .map(|n| schedule.delay(n).as_secs() / MINUTE)
            .collect();
        assert_eq!(minutes, [5, 15, 30, 60, 120, 240, 360, 360, 360]);
        assert_eq!(schedule.delay(0).as_secs(), 5 * MINUTE);
    }

    #[test]
    fn last_attempt_is_at_expiry_and_none_after() {
        let schedule = RetrySchedule::default();
        let expires = 10_000;
        assert_eq!(schedule.next_attempt(1, 1_000, expires), Some(1_300));
        assert_eq!(schedule.next_attempt(7, 9_000, expires), Some(expires));
        assert_eq!(schedule.next_attempt(8, expires, expires), None);
        assert_eq!(schedule.next_attempt(8, expires + 5, expires), None);
    }

    #[test]
    fn five_days_of_retries() {
        let schedule = RetrySchedule::default();
        let expires = 5 * 24 * 3600;
        let (mut now, mut attempts) = (0, 0);
        while let Some(next) = schedule.next_attempt(attempts + 1, now, expires) {
            attempts += 1;
            now = next;
        }
        assert_eq!(now, expires);
        // Six stepped retries, then every 6h from 7h50m to 120h, then expiry.
        assert_eq!(attempts, 6 + 18 + 1);
    }
}
