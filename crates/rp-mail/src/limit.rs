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
}

/// Never refuses.
pub struct Unlimited;

impl RateLimiter for Unlimited {
    fn try_acquire(&self, _: &str, _: u32) -> bool {
        true
    }

    fn refund(&self, _: &str, _: u32) {}
}

/// A token bucket per key: up to `limit` units at once, refilling at
/// `limit` per `period`.
pub struct MemoryRateLimiter {
    capacity: f64,
    per_second: f64,
    buckets: Mutex<HashMap<String, (f64, Instant)>>,
}

/// Above this many keys, full buckets are dropped: they hold no state that
/// a fresh bucket would not.
const PRUNE_AT: usize = 10_000;

impl MemoryRateLimiter {
    pub fn new(limit: u32, period: Duration) -> Self {
        let capacity = f64::from(limit.max(1));
        Self {
            capacity,
            per_second: capacity / period.as_secs_f64().max(1.0),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn refilled(&self, tokens: f64, since: Instant, now: Instant) -> f64 {
        let elapsed = now.saturating_duration_since(since).as_secs_f64();
        (tokens + elapsed * self.per_second).min(self.capacity)
    }
}

impl RateLimiter for MemoryRateLimiter {
    fn try_acquire(&self, key: &str, cost: u32) -> bool {
        let now = Instant::now();
        let Ok(mut buckets) = self.buckets.lock() else {
            return false;
        };
        if buckets.len() > PRUNE_AT {
            buckets
                .retain(|_, (tokens, since)| self.refilled(*tokens, *since, now) < self.capacity);
        }
        let (tokens, since) = buckets
            .entry(key.to_owned())
            .or_insert((self.capacity, now));
        let available = self.refilled(*tokens, *since, now);
        let cost = f64::from(cost);
        if cost > available {
            return false;
        }
        *tokens = available - cost;
        *since = now;
        true
    }

    fn refund(&self, key: &str, cost: u32) {
        let now = Instant::now();
        let Ok(mut buckets) = self.buckets.lock() else {
            return;
        };
        if let Some((tokens, since)) = buckets.get_mut(key) {
            // `refilled` caps what is taken next at the limit.
            *tokens = self.refilled(*tokens, *since, now) + f64::from(cost);
            *since = now;
        }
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
}
