//! Backoff and the order counters (docs/acme.md 7). Pure functions of the
//! persisted [`AcmeState`](crate::AcmeState) and the time.

use crate::plan::jitter;

/// Waits after the 1st, 2nd, ... failed order, seconds; the last repeats.
pub const BACKOFF: [i64; 5] = [300, 1_800, 7_200, 21_600, 43_200];
/// Backoff jitter: up to a tenth of the wait.
pub const BACKOFF_JITTER_DIVISOR: i64 = 10;
/// The cap on the wait when the served certificate expires soon.
pub const URGENT_BACKOFF: i64 = 3_600;
/// "Expires soon" for [`URGENT_BACKOFF`].
pub const URGENT_WITHIN: i64 = 3 * 86_400;
/// Without a `Retry-After`, a `rateLimited` answer waits this long.
pub const RATE_LIMITED_DEFAULT: i64 = 3_600;
/// The longest a `rateLimited` answer makes the controller wait: Let's
/// Encrypt's longest documented wait is a week.
pub const RATE_LIMITED_MAX: i64 = 7 * 86_400;

pub const ORDERS_PER_HOUR: usize = 3;
pub const ORDERS_PER_DAY: usize = 10;
pub const CERTS_PER_NAMES_PER_WEEK: usize = 4;

const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;
const WEEK: i64 = 7 * DAY;

/// The least a wait after `failures` consecutive failed orders can be,
/// before jitter. `expires_in` is the time the served certificate has
/// left, if any is served.
pub fn backoff_floor(failures: u32, expires_in: Option<i64>) -> i64 {
    if failures == 0 {
        return 0;
    }
    let index = (failures as usize - 1).min(BACKOFF.len() - 1);
    let base = BACKOFF[index];
    match expires_in {
        Some(left) if left < URGENT_WITHIN => base.min(URGENT_BACKOFF),
        _ => base,
    }
}

/// Near expiry, the longest any failure backoff lasts, jitter included:
/// also one set before the certificate came near its end.
pub fn urgent_cap(expires_in: Option<i64>) -> Option<i64> {
    expires_in
        .filter(|left| *left < URGENT_WITHIN)
        .map(|_| URGENT_BACKOFF + URGENT_BACKOFF / BACKOFF_JITTER_DIVISOR)
}

/// The wait after `failures` consecutive failed orders, jitter included.
/// `seed` spreads servers apart.
pub fn backoff(failures: u32, expires_in: Option<i64>, seed: &str, mix: i64) -> i64 {
    let floor = backoff_floor(failures, expires_in);
    floor + jitter(seed, mix, floor / BACKOFF_JITTER_DIVISOR)
}

/// Drops counter entries too old to matter.
pub fn prune(attempts: &mut Vec<i64>, issued: &mut Vec<(i64, Vec<String>)>, now: i64) {
    attempts.retain(|t| *t > now - DAY);
    issued.retain(|(t, _)| *t > now - WEEK);
}

/// The earliest time a new order may start under the hourly and daily
/// counts (`now` when one may start now).
pub fn next_order_allowed(attempts: &[i64], now: i64) -> i64 {
    let mut allowed = now;
    allowed = allowed.max(window_allows(attempts, now, HOUR, ORDERS_PER_HOUR));
    allowed = allowed.max(window_allows(attempts, now, DAY, ORDERS_PER_DAY));
    allowed
}

/// The earliest time a certificate for `names` may be issued under the
/// weekly count for one set of names.
pub fn next_issue_allowed(issued: &[(i64, Vec<String>)], names: &[String], now: i64) -> i64 {
    let key = name_set(names);
    let times: Vec<i64> = issued
        .iter()
        .filter(|(_, n)| *n == key)
        .map(|(t, _)| *t)
        .collect();
    now.max(window_allows(&times, now, WEEK, CERTS_PER_NAMES_PER_WEEK))
}

/// The sorted, deduplicated set of names, as the counters keep it.
pub fn name_set(names: &[String]) -> Vec<String> {
    let mut set: Vec<String> = names.iter().map(|n| n.to_ascii_lowercase()).collect();
    set.sort();
    set.dedup();
    set
}

/// When one more event fits in any `window` seconds with at most `max`
/// events, given the past events `times`.
fn window_allows(times: &[i64], now: i64, window: i64, max: usize) -> i64 {
    let mut recent: Vec<i64> = times
        .iter()
        .copied()
        .filter(|t| *t > now - window)
        .collect();
    if recent.len() < max {
        return now;
    }
    recent.sort_unstable();
    // The oldest event that has to leave the window first.
    recent[recent.len() - max] + window
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff_floor(0, None), 0);
        assert_eq!(backoff_floor(1, None), 300);
        assert_eq!(backoff_floor(2, None), 1_800);
        assert_eq!(backoff_floor(5, None), 43_200);
        assert_eq!(backoff_floor(50, None), 43_200);
        assert_eq!(backoff_floor(5, Some(2 * DAY)), 3_600);
        assert_eq!(backoff_floor(1, Some(2 * DAY)), 300);
        assert_eq!(backoff_floor(5, Some(4 * DAY)), 43_200);
        // Any host name: the seed only spreads the waits.
        let seed = std::process::id().to_string();
        for failures in 1..8 {
            let wait = backoff(failures, None, &seed, 7);
            let floor = backoff_floor(failures, None);
            assert!(wait >= floor && wait <= floor + floor / 10);
        }
    }

    #[test]
    fn three_an_hour_ten_a_day() {
        let now = 1_000_000;
        assert_eq!(next_order_allowed(&[], now), now);
        let three = [now - 100, now - 200, now - 3_000];
        assert_eq!(next_order_allowed(&three, now), now - 3_000 + HOUR);
        let spread: Vec<i64> = (0..10).map(|i| now - 2 * HOUR * (i + 1)).collect();
        assert_eq!(next_order_allowed(&spread, now), now - 20 * HOUR + DAY);
        assert_eq!(next_order_allowed(&spread[..9], now), now);
    }

    #[test]
    fn four_a_week_per_name_set() {
        let now = 10_000_000;
        let a = vec!["b.test".to_string(), "a.test".to_string()];
        let other = vec!["a.test".to_string()];
        let issued: Vec<(i64, Vec<String>)> = (0..4)
            .map(|i| (now - DAY * (i + 1), name_set(&a)))
            .collect();
        assert_eq!(next_issue_allowed(&issued, &a, now), now - 4 * DAY + WEEK);
        assert_eq!(next_issue_allowed(&issued, &other, now), now);
        assert_eq!(next_issue_allowed(&issued[..3], &a, now), now);
    }

    #[test]
    fn prune_keeps_what_counts() {
        let now = 10_000_000;
        let mut attempts = vec![now - DAY - 1, now - 5];
        let mut issued = vec![(now - WEEK - 1, vec![]), (now - 5, vec![])];
        prune(&mut attempts, &mut issued, now);
        assert_eq!(attempts, vec![now - 5]);
        assert_eq!(issued.len(), 1);
    }
}
