//! Sending limits. Behind a trait so a cluster can share counters later;
//! the in-memory limiter is per node.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub trait RateLimiter: Send + Sync + 'static {
    /// Takes `cost` from `key`'s allowance. Returns false, taking nothing,
    /// when that would exceed it.
    fn try_acquire(&self, key: &str, cost: u32) -> bool;
    /// Gives back `cost` that [`RateLimiter::try_acquire`] took, for work
    /// that then did not happen.
    fn refund(&self, key: &str, cost: u32);
    /// Changes the limit of every key; what was taken stays taken.
    fn set_limit(&self, limit: u32);
}

/// Never refuses.
pub struct Unlimited;

impl RateLimiter for Unlimited {
    fn try_acquire(&self, _: &str, _: u32) -> bool {
        true
    }

    fn refund(&self, _: &str, _: u32) {}

    fn set_limit(&self, _: u32) {}
}

/// At most `limit` units at once per key, which come back at `limit` per
/// `period`. The limit can change while the server runs.
///
/// Rules:
/// 1. What was taken counts until it came back or was refunded, whatever
///    happens to the limit: lowering and raising it forgives nothing.
/// 2. It comes back at the limit's rate, or faster where that is needed to
///    have all of it back a `period` after the last was taken: a lowered
///    limit makes nobody wait for longer. A limit counts only for the time
///    it applied, so raising it by mistake forgives next to nothing.
pub struct MemoryRateLimiter {
    period: f64,
    buckets: Mutex<Buckets>,
}

struct Buckets {
    limit: f64,
    used: HashMap<String, Used>,
}

/// What a key has used.
struct Used {
    /// At `since`. Negative after a late refund, which is worth nothing
    /// once read.
    units: f64,
    since: Instant,
    /// All that was in use when the last was taken: at least this much
    /// comes back in a period.
    taken: f64,
}

impl Used {
    /// What is still in use at `now`, when `limit` applied since `since`.
    fn at(&self, now: Instant, limit: f64, period: f64) -> f64 {
        let elapsed = now.saturating_duration_since(self.since).as_secs_f64();
        (self.units - elapsed * self.taken.max(limit) / period).max(0.0)
    }
}

/// Above this many keys, unused ones are dropped: they hold no state that
/// a fresh one would not.
const PRUNE_AT: usize = 10_000;

impl MemoryRateLimiter {
    pub fn new(limit: u32, period: Duration) -> Self {
        Self {
            period: period.as_secs_f64().max(1.0),
            buckets: Mutex::new(Buckets {
                limit: f64::from(limit.max(1)),
                used: HashMap::new(),
            }),
        }
    }

    fn take(&self, key: &str, cost: u32, now: Instant) -> bool {
        let Ok(mut buckets) = self.buckets.lock() else {
            return false;
        };
        let (limit, period) = (buckets.limit, self.period);
        if buckets.used.len() > PRUNE_AT {
            buckets
                .used
                .retain(|_, used| used.at(now, limit, period) > 0.0);
        }
        let used = buckets
            .used
            .get(key)
            .map_or(0.0, |used| used.at(now, limit, period));
        let units = used + f64::from(cost);
        if units > limit {
            return false;
        }
        let (since, taken) = (now, units);
        buckets.used.insert(
            key.to_owned(),
            Used {
                units,
                since,
                taken,
            },
        );
        true
    }

    fn change(&self, limit: u32, now: Instant) {
        let Ok(mut buckets) = self.buckets.lock() else {
            return;
        };
        // The time so far counts at the old limit's rate.
        let old = std::mem::replace(&mut buckets.limit, f64::from(limit.max(1)));
        for used in buckets.used.values_mut() {
            used.units = used.at(now, old, self.period);
            used.since = now;
        }
    }
}

impl RateLimiter for MemoryRateLimiter {
    fn try_acquire(&self, key: &str, cost: u32) -> bool {
        self.take(key, cost, Instant::now())
    }

    fn refund(&self, key: &str, cost: u32) {
        let Ok(mut buckets) = self.buckets.lock() else {
            return;
        };
        if let Some(used) = buckets.used.get_mut(key) {
            used.units -= f64::from(cost);
        }
    }

    fn set_limit(&self, limit: u32) {
        self.change(limit, Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_refuses_past_its_limit_per_key() {
        let limiter = MemoryRateLimiter::new(5, Duration::from_secs(3600));
        assert!(limiter.try_acquire("a", 3));
        assert!(!limiter.try_acquire("a", 3));
        assert!(limiter.try_acquire("a", 2));
        assert!(!limiter.try_acquire("a", 1));
        assert!(limiter.try_acquire("b", 5));
        assert!(Unlimited.try_acquire("a", u32::MAX));
        // What is given back can be taken again, up to the limit only.
        limiter.refund("a", 2);
        assert!(limiter.try_acquire("a", 2));
        assert!(!limiter.try_acquire("a", 1));
        limiter.refund("b", 99);
        assert!(limiter.try_acquire("b", 5));
        assert!(!limiter.try_acquire("b", 1));
    }

    #[test]
    fn bucket_refills_over_time() {
        let limiter = MemoryRateLimiter::new(2, Duration::from_secs(1));
        assert!(limiter.try_acquire("a", 2));
        std::thread::sleep(Duration::from_millis(600));
        assert!(limiter.try_acquire("a", 1));
    }

    const HOUR: Duration = Duration::from_secs(3600);

    /// The most `key` could take at `now`.
    fn room(limiter: &MemoryRateLimiter, key: &str, now: Instant) -> u32 {
        let buckets = limiter.buckets.lock().unwrap();
        let used = buckets.used.get(key);
        let used = used.map_or(0.0, |used| used.at(now, buckets.limit, limiter.period));
        (buckets.limit - used).max(0.0).round() as u32
    }

    #[test]
    fn a_new_limit_keeps_what_was_used() {
        let limiter = MemoryRateLimiter::new(5, HOUR);
        assert!(limiter.try_acquire("a", 5));
        limiter.set_limit(8);
        assert!(!limiter.try_acquire("a", 4), "the five count against eight");
        assert!(limiter.try_acquire("a", 3));
        limiter.set_limit(2);
        assert!(!limiter.try_acquire("a", 1));
        assert!(limiter.try_acquire("b", 2));
        assert!(!limiter.try_acquire("b", 1));
    }

    #[test]
    fn lowering_and_raising_the_limit_forgives_nothing() {
        let limiter = MemoryRateLimiter::new(1000, HOUR);
        assert!(limiter.try_acquire("a", 1000));
        limiter.set_limit(10);
        limiter.set_limit(1000);
        assert!(!limiter.try_acquire("a", 100));
        // A refund gives back what it stands for, not another send's.
        let limiter = MemoryRateLimiter::new(100, HOUR);
        assert!(limiter.try_acquire("a", 50) && limiter.try_acquire("a", 50));
        limiter.set_limit(50);
        limiter.refund("a", 50);
        assert!(!limiter.try_acquire("a", 40));
    }

    #[test]
    fn what_was_used_comes_back_at_the_rate_it_was_taken_under() {
        let start = Instant::now();
        let after = |minutes: u64| start + Duration::from_secs(minutes * 60);
        // Raised after half an hour: half came back at the old rate, the
        // rest comes back at the new one.
        let limiter = MemoryRateLimiter::new(100, HOUR);
        assert!(limiter.take("a", 100, start));
        limiter.change(200, after(30));
        assert_eq!(room(&limiter, "a", after(30)), 150);
        assert_eq!(room(&limiter, "a", after(36)), 170);
        // Lowered: the same hour as before, not ten.
        let limiter = MemoryRateLimiter::new(100, HOUR);
        assert!(limiter.take("a", 100, start));
        limiter.change(10, after(30));
        assert_eq!(room(&limiter, "a", after(53)), 0);
        assert_eq!(room(&limiter, "a", after(60)), 10);
        // Applying the same limit again, as every save does, changes nothing.
        limiter.change(10, after(55));
        assert_eq!(room(&limiter, "a", after(60)), 10);
        // Taken under the lower limit, it comes back at that rate.
        assert!(limiter.take("a", 10, after(61)));
        assert_eq!(room(&limiter, "a", after(91)), 5);
    }

    #[test]
    fn a_limit_raised_by_mistake_forgives_nothing() {
        let start = Instant::now();
        let after = |minutes: u64| start + Duration::from_secs(minutes * 60);
        let limiter = MemoryRateLimiter::new(10, HOUR);
        assert!(limiter.take("a", 10, start));
        limiter.change(1000, start);
        limiter.change(10, start);
        assert_eq!(room(&limiter, "a", after(1)), 0);
        assert_eq!(room(&limiter, "a", after(30)), 5);
        // Nor when something was sent meanwhile: eleven come back in the
        // hour, not in the 40 seconds that the higher limit needed.
        let limiter = MemoryRateLimiter::new(10, HOUR);
        assert!(limiter.take("a", 10, start));
        limiter.change(1000, start);
        assert!(limiter.take("a", 1, start));
        limiter.change(10, start);
        assert_eq!(room(&limiter, "a", after(1)), 0);
        assert_eq!(room(&limiter, "a", after(61)), 10);
    }
}
