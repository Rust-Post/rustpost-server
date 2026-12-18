//! The task that writes buffered counter updates (docs/spam-engine.md 5,
//! "reputation" and "campaign"). Every decision is
//! [`rp_spam::buffer::Buffer`]'s; this file only gives it a monotonic
//! clock, a time limit per write and a wake-up.
//!
//! Delivery semantics: a message recorded on a node that keeps running is
//! written until the store has it, and the store counts each message once
//! (by its keyed digest), so a batch sent again after a lost answer, or a
//! message presented again, adds nothing. A batch that failed
//! `max_attempts` times is dropped, logged and counted. Messages still in
//! memory when the process dies are lost; [`Writer::shutdown`] writes them
//! on a clean stop. Counters may therefore come out a little low, never
//! high.

use rp_spam::buffer::{Answer, Buffer, Config, Merge, Outcome, Stats};
use rp_spam::engine::BoxFuture;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Instant;

/// Writes one batch: `Ok(true)` applied now, `Ok(false)` applied before.
pub type Sink<K, V> =
    Box<dyn Fn(String, Arc<Vec<(K, V)>>) -> BoxFuture<'static, Result<bool, String>> + Send + Sync>;

/// The longest a write may take before it counts as failed (it may still
/// reach the store; the retry has the same id).
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// The task looks at the clock at least this often.
const TICK: Duration = Duration::from_secs(1);

pub struct Writer<K, V> {
    name: &'static str,
    buffer: Mutex<Buffer<K, V>>,
    wake: Notify,
    /// One write at a time from `run` and `shutdown` together.
    flight: tokio::sync::Mutex<()>,
    sink: Sink<K, V>,
    started: Instant,
    timeout: Duration,
}

impl<K: Ord + Send + 'static, V: Merge + Send + 'static> Writer<K, V> {
    /// `node` makes batch ids unique: a random number per process.
    pub fn new(name: &'static str, config: Config, node: u64, sink: Sink<K, V>) -> Self {
        Self {
            name,
            buffer: Mutex::new(Buffer::new(config, node)),
            wake: Notify::new(),
            flight: tokio::sync::Mutex::new(()),
            sink,
            started: Instant::now(),
            timeout: WRITE_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn buffer(&self) -> MutexGuard<'_, Buffer<K, V>> {
        self.buffer.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Monotonic seconds since the writer was made.
    fn now(&self) -> i64 {
        i64::try_from(self.started.elapsed().as_secs()).unwrap_or(i64::MAX)
    }

    /// Adds an update; never waits. A full buffer drops it (and counts it).
    pub fn record(&self, key: K, value: V) {
        let now = self.now();
        let full = {
            let mut buffer = self.buffer();
            buffer.record(key, value, now);
            buffer.full()
        };
        if full {
            self.wake.notify_one();
        }
    }

    pub fn stats(&self) -> Stats {
        self.buffer().stats()
    }

    /// Sends the batch that is due, if any; `false` when there was none.
    pub async fn step(&self, closing: bool) -> bool {
        let _flight = self.flight.lock().await;
        let Some(batch) = self.buffer().next(self.now(), closing) else {
            return false;
        };
        // A step dropped before its answer (a caller's time limit, an
        // aborted task) reports the batch failed, or it would stay in
        // flight for good and nothing would be written again.
        let mut pending = InFlight {
            writer: self,
            id: &batch.id,
            attempt: batch.attempt,
            armed: true,
        };
        let write = (self.sink)(batch.id.clone(), batch.entries.clone());
        let answer = match tokio::time::timeout(self.timeout, write).await {
            Ok(Ok(_)) => Answer::Applied,
            Ok(Err(error)) => {
                tracing::warn!(writer = self.name, batch = %batch.id, attempt = batch.attempt, %error, "writing counters failed");
                Answer::Failed
            }
            Err(_) => {
                tracing::warn!(writer = self.name, batch = %batch.id, attempt = batch.attempt, "writing counters timed out");
                Answer::Failed
            }
        };
        pending.armed = false;
        let outcome = self
            .buffer()
            .done(&batch.id, batch.attempt, answer, self.now());
        if let Outcome::GaveUp { updates } = outcome {
            tracing::error!(writer = self.name, batch = %batch.id, updates, "gave up writing counters");
        }
        true
    }

    /// Writes batches as they fall due, forever.
    pub async fn run(self: Arc<Self>) {
        loop {
            while self.step(false).await {}
            let wait = match self.buffer().deadline() {
                Some(at) => Duration::from_secs(u64::try_from(at - self.now()).unwrap_or(0)),
                None => TICK,
            }
            .clamp(Duration::from_millis(50), TICK);
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = self.wake.notified() => {}
            }
        }
    }

    /// Writes everything still buffered, within `limit`; for a clean stop.
    /// Whatever cannot be written in time is lost.
    pub async fn shutdown(&self, limit: Duration) {
        let flushed = tokio::time::timeout(limit, async { while self.step(true).await {} }).await;
        if flushed.is_err() {
            tracing::warn!(writer = self.name, "counters not written before shutdown");
        }
    }
}

/// The batch a step has in flight, until its answer.
struct InFlight<'a, K: Ord + Send + 'static, V: Merge + Send + 'static> {
    writer: &'a Writer<K, V>,
    id: &'a str,
    attempt: u32,
    armed: bool,
}

impl<K: Ord + Send + 'static, V: Merge + Send + 'static> Drop for InFlight<'_, K, V> {
    fn drop(&mut self) {
        if self.armed {
            let now = self.writer.now();
            self.writer
                .buffer()
                .done(self.id, self.attempt, Answer::Failed, now);
            tracing::warn!(writer = self.writer.name, batch = %self.id, "writing counters was cancelled");
        }
    }
}

/// A random number for batch ids.
pub fn node_nonce() -> u64 {
    let mut bytes = [0u8; 8];
    if getrandom::fill(&mut bytes).is_err() {
        // Not secret, only unique: the time will do.
        return std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
    }
    u64::from_le_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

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

    type Written = Arc<Mutex<Vec<(String, Vec<(u8, u64)>)>>>;

    /// A sink that fails the first `failures` writes, hangs on the first
    /// `hangs`, and records what it applied.
    fn sink(written: Written, failures: usize, hangs: usize) -> Sink<u8, Count> {
        let calls = Arc::new(AtomicUsize::new(0));
        Box::new(move |id, entries| {
            let written = written.clone();
            let call = calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                if call < hangs {
                    std::future::pending::<()>().await;
                }
                // The write reaches the store even when it then fails.
                let mut log = written.lock().unwrap();
                if log.iter().any(|(seen, _)| *seen == id) {
                    return Ok(false);
                }
                log.push((id, entries.iter().map(|(k, v)| (*k, v.0)).collect()));
                if call < hangs + failures {
                    return Err("lost answer".into());
                }
                Ok(true)
            })
        })
    }

    fn config() -> Config {
        Config {
            max_keys: 100,
            flush_keys: 10,
            interval: 5,
            retry_min: 1,
            retry_max: 4,
            max_attempts: 5,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn updates_are_written_after_the_interval_and_once_despite_lost_answers() {
        let written: Written = Arc::default();
        let writer = Arc::new(
            Writer::new("test", config(), 1, sink(written.clone(), 2, 1))
                .with_timeout(Duration::from_secs(2)),
        );
        tokio::spawn(writer.clone().run());
        writer.record(1, Count(1));
        writer.record(1, Count(1));
        writer.record(2, Count(1));
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(written.lock().unwrap().is_empty());
        // One hang (timed out), one lost answer after the write, then a
        // retry the store recognises.
        tokio::time::sleep(Duration::from_secs(30)).await;
        let log = written.lock().unwrap().clone();
        assert_eq!(log.len(), 1, "{log:?}");
        assert_eq!(log[0].1, [(1, 2), (2, 1)]);
        let stats = writer.stats();
        assert_eq!((stats.applied, stats.failures, stats.dropped), (3, 2, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_batch_is_written_at_once_and_shutdown_writes_the_rest() {
        let written: Written = Arc::default();
        let writer = Arc::new(Writer::new(
            "test",
            config(),
            1,
            sink(written.clone(), 0, 0),
        ));
        tokio::spawn(writer.clone().run());
        // The task is asleep when the buffer fills: only the wake-up sends.
        tokio::time::sleep(Duration::from_millis(1)).await;
        for key in 0..10 {
            writer.record(key, Count(1));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(written.lock().unwrap().len(), 1);
        writer.record(42, Count(1));
        writer.shutdown(Duration::from_secs(1)).await;
        let log = written.lock().unwrap().clone();
        assert_eq!(log.len(), 2);
        assert_eq!(log[1].1, [(42, 1)]);
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_write_does_not_wedge_the_writer() {
        let written: Written = Arc::default();
        // The first write hangs past the shutdown's time limit.
        let writer = Arc::new(
            Writer::new("test", config(), 1, sink(written.clone(), 0, 1))
                .with_timeout(Duration::from_secs(60)),
        );
        writer.record(1, Count(1));
        writer.shutdown(Duration::from_secs(1)).await;
        assert!(written.lock().unwrap().is_empty());
        tokio::spawn(writer.clone().run());
        tokio::time::sleep(Duration::from_secs(10)).await;
        let log = written.lock().unwrap().clone();
        assert_eq!(log.len(), 1, "{log:?}");
        assert_eq!(writer.stats().applied, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn shutdown_retries_until_everything_is_written() {
        let written: Written = Arc::default();
        let writer = Writer::new("test", config(), 1, sink(written.clone(), 1, 0));
        writer.record(1, Count(1));
        writer.shutdown(Duration::from_secs(5)).await;
        // The first write reached the store but its answer was lost; the
        // retry is recognised.
        assert_eq!(written.lock().unwrap().len(), 1);
        assert_eq!(writer.stats().applied, 1);
    }
}
