//! Counter updates buffered in memory and written in batches
//! (docs/spam-engine.md 5, "reputation" and "campaign").
//!
//! Every delivered message updates a few counters (its sender's
//! reputation, its campaign's sightings). Writing each one at once would
//! cost a transaction per message; the buffer keeps them by message (its
//! keyed digest) and a writer task in `rp-mail` sends one batch every few
//! seconds. This module
//! holds every decision of that writer and does no I/O: it reads no clock
//! (callers pass `now`, monotonic seconds) and sends nothing (callers take a
//! [`Batch`], send it, and report the [`Answer`]).
//!
//! Rules it keeps:
//!
//! 1. A message counts at most once, however often it is presented: a
//!    batch retried after a lost answer, a message the sending server
//!    retries after a temporary failure, the same message on another node.
//!    The buffer keeps the first presentation of each message ([`First`])
//!    and the store applies each message once (by its keyed digest, within
//!    the window it remembers deliveries), in the same statement that
//!    updates the counters.
//! 2. While the node lives, an accepted update is applied, or counted as
//!    dropped when its batch is given up after `max_attempts` failures.
//! 3. Memory is bounded: at most `max_keys` keys wait in the open batch,
//!    plus one sealed batch. An update for a new key beyond that is dropped
//!    and counted; an update for a key already waiting is merged.
//! 4. At most one batch is in flight. An answer for anything but the batch
//!    and the attempt in flight changes nothing.
//! 5. The open batch is sealed when it holds `flush_keys` keys, `interval`
//!    seconds after its first update, or when closing. A failed batch is
//!    retried after a backoff between `retry_min` and `retry_max`, at once
//!    when closing.
//! 6. Waits are measured on a monotonic clock the caller passes (`now`,
//!    in seconds); the times inside the values, which the counters decay
//!    by, are wall-clock times the values carry themselves. A wall clock
//!    that jumps changes what the values say, never when they are sent.
//!
//! Across a crash the buffer is lost (at most `max_keys` messages and one
//! batch): the counters are statistics, and losing a few seconds of them
//! is better than counting them twice.

use std::collections::BTreeMap;
use std::sync::Arc;

/// A value updates of one key merge into.
pub trait Merge {
    /// Adds `other`, which happened before, after or at the same time.
    /// Must be commutative and associative: the store applies batches of
    /// several nodes in any order.
    fn merge(&mut self, other: Self);
    /// How many updates the value holds, for the counts of applied and
    /// dropped updates.
    fn updates(&self) -> u64;
}

/// The first presentation of one message, with how many times it was
/// presented: another presentation (a retry, a copy) is the same message.
/// The earliest wins (then the smallest value), so the choice does not
/// depend on the order presentations merge in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct First<T> {
    pub at: i64,
    pub value: T,
    pub count: u64,
}

impl<T> First<T> {
    pub fn new(at: i64, value: T) -> Self {
        Self {
            at,
            value,
            count: 1,
        }
    }
}

impl<T: Ord> Merge for First<T> {
    fn merge(&mut self, other: Self) {
        if (other.at, &other.value) < (self.at, &self.value) {
            self.at = other.at;
            self.value = other.value;
        }
        self.count += other.count;
    }

    fn updates(&self) -> u64 {
        self.count
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    /// Keys that may wait in the open batch.
    pub max_keys: usize,
    /// Keys from which the open batch is sealed at once.
    pub flush_keys: usize,
    /// Seconds after its first update the open batch is sealed.
    pub interval: i64,
    pub retry_min: i64,
    pub retry_max: i64,
    /// Attempts after which a failing batch is given up.
    pub max_attempts: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_keys: 20_000,
            flush_keys: 500,
            interval: 5,
            retry_min: 1,
            retry_max: 60,
            max_attempts: 8,
        }
    }
}

/// A batch to send. `entries` are unique by key.
#[derive(Debug)]
pub struct Batch<K, V> {
    pub id: String,
    /// 1 for the first attempt.
    pub attempt: u32,
    pub entries: Arc<Vec<(K, V)>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// The store applied the batch now or had applied it before.
    Applied,
    /// It failed, timed out or the answer was lost: the store may or may
    /// not have applied it.
    Failed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied {
        updates: u64,
    },
    /// Will be sent again from `at`.
    Retry {
        at: i64,
    },
    /// Failed `max_attempts` times; its updates are counted as dropped.
    GaveUp {
        updates: u64,
    },
    /// The answer was for no batch in flight; nothing changed.
    Stale,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub accepted: u64,
    pub applied: u64,
    /// Refused because the buffer was full, or given up.
    pub dropped: u64,
    pub failures: u64,
}

struct Sealed<K, V> {
    id: String,
    entries: Arc<Vec<(K, V)>>,
    updates: u64,
    /// Attempts started.
    attempts: u32,
    in_flight: bool,
    retry_at: i64,
}

pub struct Buffer<K, V> {
    config: Config,
    node: u64,
    sequence: u64,
    open: BTreeMap<K, V>,
    opened_at: Option<i64>,
    sealed: Option<Sealed<K, V>>,
    stats: Stats,
}

impl<K: Ord, V: Merge> Buffer<K, V> {
    /// `node` makes batch ids unique among nodes and restarts: a random
    /// number per process.
    pub fn new(config: Config, node: u64) -> Self {
        Self {
            config,
            node,
            sequence: 0,
            open: BTreeMap::new(),
            opened_at: None,
            sealed: None,
            stats: Stats::default(),
        }
    }

    /// Adds an update; `false` if it was dropped (rule 3).
    pub fn record(&mut self, key: K, value: V, now: i64) -> bool {
        let updates = value.updates();
        match self.open.get_mut(&key) {
            Some(waiting) => waiting.merge(value),
            None => {
                if self.open.len() >= self.config.max_keys {
                    self.stats.dropped += updates;
                    return false;
                }
                self.open.insert(key, value);
            }
        }
        self.opened_at.get_or_insert(now);
        self.stats.accepted += updates;
        true
    }

    fn due(&self, now: i64, closing: bool) -> bool {
        !self.open.is_empty()
            && (closing
                || self.open.len() >= self.config.flush_keys
                || self
                    .opened_at
                    .is_some_and(|at| now.saturating_sub(at) >= self.config.interval))
    }

    /// The batch to send now, if any; it is in flight until [`done`].
    ///
    /// [`done`]: Buffer::done
    pub fn next(&mut self, now: i64, closing: bool) -> Option<Batch<K, V>> {
        if self.sealed.is_none() && self.due(now, closing) {
            let open = std::mem::take(&mut self.open);
            self.opened_at = None;
            self.sequence += 1;
            let entries: Vec<(K, V)> = open.into_iter().collect();
            self.sealed = Some(Sealed {
                id: format!("{:016x}-{}", self.node, self.sequence),
                updates: entries.iter().map(|(_, v)| v.updates()).sum(),
                entries: Arc::new(entries),
                attempts: 0,
                in_flight: false,
                retry_at: now,
            });
        }
        let sealed = self.sealed.as_mut()?;
        if sealed.in_flight {
            return None;
        }
        if !closing && now < sealed.retry_at {
            return None;
        }
        sealed.in_flight = true;
        sealed.attempts += 1;
        Some(Batch {
            id: sealed.id.clone(),
            attempt: sealed.attempts,
            entries: sealed.entries.clone(),
        })
    }

    /// The answer for the batch `id`, attempt `attempt`.
    pub fn done(&mut self, id: &str, attempt: u32, answer: Answer, now: i64) -> Outcome {
        let Some(sealed) = self.sealed.as_mut() else {
            return Outcome::Stale;
        };
        if !sealed.in_flight || sealed.id != id || sealed.attempts != attempt {
            return Outcome::Stale;
        }
        sealed.in_flight = false;
        match answer {
            Answer::Applied => {
                let updates = sealed.updates;
                self.sealed = None;
                self.stats.applied += updates;
                Outcome::Applied { updates }
            }
            Answer::Failed => {
                self.stats.failures += 1;
                if sealed.attempts >= self.config.max_attempts {
                    let updates = sealed.updates;
                    self.sealed = None;
                    self.stats.dropped += updates;
                    return Outcome::GaveUp { updates };
                }
                let shift = (sealed.attempts - 1).min(30);
                let wait = self
                    .config
                    .retry_min
                    .max(1)
                    .saturating_mul(1 << shift)
                    .min(self.config.retry_max);
                sealed.retry_at = now.saturating_add(wait);
                Outcome::Retry {
                    at: sealed.retry_at,
                }
            }
        }
    }

    /// When [`next`] may next return a batch without a new update; `None`
    /// when nothing waits or a batch is in flight.
    ///
    /// [`next`]: Buffer::next
    pub fn deadline(&self) -> Option<i64> {
        match &self.sealed {
            Some(sealed) if sealed.in_flight => None,
            Some(sealed) => Some(sealed.retry_at),
            None => self
                .opened_at
                .map(|at| at.saturating_add(self.config.interval)),
        }
    }

    /// Whether the open batch is full enough to seal at once.
    pub fn full(&self) -> bool {
        self.open.len() >= self.config.flush_keys
    }

    /// Nothing waits and nothing is in flight.
    pub fn is_idle(&self) -> bool {
        self.open.is_empty() && self.sealed.is_none()
    }

    pub fn open_keys(&self) -> usize {
        self.open.len()
    }

    pub fn in_flight(&self) -> bool {
        self.sealed.as_ref().is_some_and(|s| s.in_flight)
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// The open batch's values, for tests.
    pub fn open_values(&self) -> impl Iterator<Item = (&K, &V)> {
        self.open.iter()
    }

    /// The sealed batch's entries, for tests.
    pub fn sealed_entries(&self) -> Option<&[(K, V)]> {
        self.sealed.as_ref().map(|s| s.entries.as_slice())
    }
}

#[cfg(test)]
#[path = "buffer_model.rs"]
mod model;

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, PartialEq)]
    struct Count(u64);

    impl Merge for Count {
        fn merge(&mut self, other: Self) {
            self.0 += other.0;
        }
        fn updates(&self) -> u64 {
            self.0
        }
    }

    fn config() -> Config {
        Config {
            max_keys: 3,
            flush_keys: 2,
            interval: 10,
            retry_min: 2,
            retry_max: 8,
            max_attempts: 3,
        }
    }

    #[test]
    fn a_batch_waits_for_its_interval_or_its_size() {
        let mut buffer = Buffer::new(config(), 7);
        assert!(buffer.record("a", Count(1), 100));
        assert!(buffer.next(105, false).is_none());
        assert_eq!(buffer.deadline(), Some(110));
        assert!(buffer.record("a", Count(2), 106));
        assert!(buffer.next(109, false).is_none());
        let batch = buffer.next(110, false).unwrap();
        assert_eq!(batch.id, "0000000000000007-1");
        assert_eq!(batch.entries.as_slice(), [("a", Count(3))]);
        assert_eq!(
            buffer.done(&batch.id, 1, Answer::Applied, 111),
            Outcome::Applied { updates: 3 }
        );
        assert!(buffer.is_idle());
        // Two keys seal at once.
        buffer.record("a", Count(1), 112);
        buffer.record("b", Count(1), 112);
        assert!(buffer.full());
        assert!(buffer.next(112, false).is_some());
    }

    #[test]
    fn a_retry_sends_the_same_batch_and_gives_up_after_max_attempts() {
        let mut buffer = Buffer::new(config(), 1);
        buffer.record("a", Count(1), 0);
        let first = buffer.next(0, true).unwrap();
        // New updates wait in a new open batch meanwhile.
        buffer.record("a", Count(5), 0);
        assert!(buffer.next(0, true).is_none(), "one batch in flight");
        assert_eq!(
            buffer.done(&first.id, 1, Answer::Failed, 0),
            Outcome::Retry { at: 2 }
        );
        assert!(buffer.next(1, false).is_none());
        let second = buffer.next(2, false).unwrap();
        assert_eq!((second.id.as_str(), second.attempt), (first.id.as_str(), 2));
        assert_eq!(second.entries.as_slice(), [("a", Count(1))]);
        assert_eq!(
            buffer.done(&second.id, 2, Answer::Failed, 2),
            Outcome::Retry { at: 6 }
        );
        let third = buffer.next(6, false).unwrap();
        assert_eq!(
            buffer.done(&third.id, 3, Answer::Failed, 6),
            Outcome::GaveUp { updates: 1 }
        );
        assert_eq!(buffer.stats().dropped, 1);
        // The open batch is next.
        let next = buffer.next(20, false).unwrap();
        assert_ne!(next.id, first.id);
        assert_eq!(next.entries.as_slice(), [("a", Count(5))]);
    }

    #[test]
    fn stale_answers_change_nothing() {
        let mut buffer = Buffer::new(config(), 1);
        buffer.record("a", Count(1), 0);
        let batch = buffer.next(0, true).unwrap();
        assert_eq!(buffer.done("other", 1, Answer::Applied, 0), Outcome::Stale);
        assert_eq!(
            buffer.done(&batch.id, 2, Answer::Applied, 0),
            Outcome::Stale
        );
        assert!(buffer.in_flight());
        assert_eq!(
            buffer.done(&batch.id, 1, Answer::Failed, 0),
            Outcome::Retry { at: 2 }
        );
        // The failed attempt's late answer, once more.
        assert_eq!(
            buffer.done(&batch.id, 1, Answer::Applied, 1),
            Outcome::Stale
        );
        assert!(!buffer.is_idle());
    }

    #[test]
    fn a_full_buffer_drops_new_keys_but_merges_known_ones() {
        let mut buffer = Buffer::new(config(), 1);
        for key in ["a", "b", "c"] {
            assert!(buffer.record(key, Count(1), 0));
        }
        assert!(!buffer.record("d", Count(4), 0));
        assert!(buffer.record("a", Count(1), 0));
        assert_eq!(buffer.stats().dropped, 4);
        assert_eq!(buffer.stats().accepted, 4);
    }

    #[test]
    fn a_steady_stream_of_updates_does_not_postpone_the_flush() {
        let mut buffer = Buffer::new(config(), 1);
        for at in 0..10 {
            buffer.record("a", Count(1), at);
            assert!(buffer.next(at, false).is_none());
        }
        let batch = buffer.next(10, false).unwrap();
        assert_eq!(batch.entries.as_slice(), [("a", Count(10))]);
    }

    #[test]
    fn backoff_doubles_up_to_its_cap_and_nothing_is_due_in_flight() {
        let mut buffer = Buffer::new(
            Config {
                max_attempts: 10,
                ..config()
            },
            1,
        );
        buffer.record("a", Count(1), 0);
        let mut now = 10;
        let mut waits = Vec::new();
        for attempt in 1..=5 {
            let batch = buffer.next(now, false).unwrap();
            assert_eq!(buffer.deadline(), None, "in flight");
            let Outcome::Retry { at } = buffer.done(&batch.id, attempt, Answer::Failed, now) else {
                panic!("not retried");
            };
            assert_eq!(buffer.deadline(), Some(at));
            waits.push(at - now);
            now = at;
        }
        assert_eq!(waits, [2, 4, 8, 8, 8]);
    }

    #[test]
    fn the_first_presentation_wins_in_any_order() {
        let presentations = [
            First::new(20, "b"),
            First::new(10, "c"),
            First::new(10, "a"),
        ];
        let fold = |order: [usize; 3]| {
            let mut first = presentations[order[0]].clone();
            for i in &order[1..] {
                first.merge(presentations[*i].clone());
            }
            first
        };
        let expected = First {
            at: 10,
            value: "a",
            count: 3,
        };
        for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2], [1, 2, 0]] {
            assert_eq!(fold(order), expected, "{order:?}");
        }
    }

    #[test]
    fn closing_seals_and_sends_at_once() {
        let mut buffer = Buffer::new(config(), 1);
        buffer.record("a", Count(1), 0);
        let batch = buffer.next(0, true).unwrap();
        buffer.done(&batch.id, 1, Answer::Failed, 0);
        assert!(buffer.next(0, false).is_none());
        assert!(
            buffer.next(0, true).is_some(),
            "closing ignores the backoff"
        );
    }
}
