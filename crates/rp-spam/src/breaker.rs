//! The circuit breaker in front of Rspamd (docs/spam-engine.md 7, "Circuit
//! breaker rules").
//!
//! A pure controller: it holds the state and makes every decision, does no
//! I/O and reads time from an injected [`Clock`]. The analyzer asks it for
//! a [`Permit`] before each request and reports the answer on the permit.
//!
//! Rules this module keeps:
//!
//! 1. Closed: every ask is granted. `failures` consecutive failures of
//!    current requests open the breaker; a success of a current request
//!    resets the count.
//! 2. Open: no ask is granted until `open` has passed since it opened.
//! 3. Half-open (open, and its time is over): the first ask is granted as
//!    the probe; every other ask is refused until the probe answers or its
//!    time limit (`probe_limit`) passes.
//! 4. The probe's success closes the breaker. Its failure opens it again
//!    for another `open`, counted from the failure; a probe that neither
//!    succeeds nor fails within its time limit counts as failed at the end
//!    of that limit.
//! 5. Every permit carries the generation it was granted in. Opening the
//!    breaker and changing its target start a new generation, and an
//!    answer of an earlier generation changes nothing: a request sent
//!    before the breaker opened, or before the probe, never closes or
//!    opens it. (A probe is granted in the generation its opening started,
//!    where no other permit exists, and closing keeps that generation: the
//!    probe was its only permit.)
//! 6. Settings of an older revision never replace newer ones (messages
//!    analyzed with older settings may still be running). A new target
//!    (URL or TLS policy) closes the breaker in a new generation, so
//!    answers about the old target do not count; new thresholds apply from
//!    the next answer, and an open period keeps the end it was given.
//! 7. A request for another target than the current one (a message still
//!    analyzed with older settings) is neither refused nor counted: its
//!    permit is detached.
//! 8. A permit dropped without an answer was cancelled here (the engine's
//!    deadline, a closed session), which says nothing about Rspamd: it
//!    does not count, and a cancelled probe frees the probe's place, so
//!    the next ask is the probe. The analyzer's own time limit is shorter
//!    than the engine's, so Rspamd's slowness arrives as a failure.
//! 9. Only an answer counts. The caller decides what is one: a message
//!    Rspamd rejected or answered oddly still proves it is up.

use crate::metrics::Metrics;
use crate::settings;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// What the metrics show (`rustpost_spam_rspamd_breaker_state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Closed,
    /// The open period is over: the next ask is the probe, or the probe
    /// is out.
    HalfOpen,
    Open,
}

impl State {
    /// 0 closed, 1 half-open, 2 open.
    pub fn gauge(self) -> u8 {
        match self {
            State::Closed => 0,
            State::HalfOpen => 1,
            State::Open => 2,
        }
    }
}

/// The breaker's settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Consecutive failures that open a closed breaker (rule 1).
    pub failures: u32,
    /// How long an open breaker refuses (rule 2).
    pub open: Duration,
    /// How long the probe may take (rule 4): at least as long as the
    /// engine lets an analyzer run.
    pub probe_limit: Duration,
    /// Identifies what requests go to: a change resets (rule 6).
    pub target: u64,
}

impl Config {
    pub fn from_settings(settings: &settings::Settings) -> Self {
        let rspamd = &settings.rspamd;
        Self {
            failures: rspamd.breaker.failures,
            open: Duration::from_secs(rspamd.breaker.open_seconds),
            probe_limit: Duration::from_millis(
                rspamd.timeout_ms.max(settings.limits.analyzer_timeout_ms),
            ),
            target: target(rspamd),
        }
    }
}

/// What requests go to and how: the worker's URL and the TLS policy.
pub fn target(rspamd: &settings::Rspamd) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    rspamd.url.hash(&mut hasher);
    rspamd.insecure_tls.hash(&mut hasher);
    hasher.finish()
}

impl Default for Config {
    fn default() -> Self {
        Self::from_settings(&settings::Settings::default())
    }
}

/// Monotonic time since some origin.
pub trait Clock: Send + Sync + 'static {
    fn now(&self) -> Duration;
}

pub struct SystemClock(Instant);

impl Default for SystemClock {
    fn default() -> Self {
        Self(Instant::now())
    }
}

impl Clock for SystemClock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Outcome {
    Success,
    Failure,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Phase {
    Closed {
        failures: u32,
    },
    Open {
        until: Duration,
    },
    /// The probe is out until `deadline`.
    Probing {
        deadline: Duration,
    },
}

struct Inner {
    phase: Phase,
    generation: u64,
    config: Config,
    revision: Option<i64>,
}

impl Inner {
    /// Rule 4: a probe past its time limit failed at that limit.
    fn settle(&mut self, now: Duration) {
        if let Phase::Probing { deadline } = self.phase
            && now >= deadline
        {
            self.open(deadline);
        }
    }

    fn open(&mut self, at: Duration) {
        self.phase = Phase::Open {
            until: at + self.config.open,
        };
        self.generation += 1;
    }

    fn state(&self, now: Duration) -> State {
        match self.phase {
            Phase::Closed { .. } => State::Closed,
            Phase::Open { until } if now < until => State::Open,
            Phase::Open { .. } | Phase::Probing { .. } => State::HalfOpen,
        }
    }
}

pub struct Breaker {
    inner: Mutex<Inner>,
    clock: Arc<dyn Clock>,
    metrics: Option<Arc<Metrics>>,
}

impl Breaker {
    pub fn new(config: Config, metrics: Option<Arc<Metrics>>) -> Arc<Self> {
        Self::with_clock(config, Arc::new(SystemClock::default()), metrics)
    }

    pub fn with_clock(
        config: Config,
        clock: Arc<dyn Clock>,
        metrics: Option<Arc<Metrics>>,
    ) -> Arc<Self> {
        let breaker = Arc::new(Self {
            inner: Mutex::new(Inner {
                phase: Phase::Closed { failures: 0 },
                generation: 0,
                config,
                revision: None,
            }),
            clock,
            metrics,
        });
        if let Some(metrics) = &breaker.metrics {
            metrics.breaker(State::Closed.gauge());
        }
        breaker
    }

    /// Runs `change` on the state at the current time, then shows the
    /// state to the metrics.
    fn with<T>(&self, change: impl FnOnce(&mut Inner, Duration) -> T) -> T {
        let now = self.clock.now();
        let mut inner = match self.inner.lock() {
            Ok(inner) => inner,
            Err(poisoned) => poisoned.into_inner(),
        };
        inner.settle(now);
        let result = change(&mut inner, now);
        if let Some(metrics) = &self.metrics {
            metrics.breaker(inner.state(now).gauge());
        }
        result
    }

    /// Takes the settings of `revision` (rule 6).
    pub fn configure(&self, revision: i64, config: Config) {
        self.with(|inner, _| {
            if inner.revision.is_some_and(|current| revision < current) {
                return;
            }
            inner.revision = Some(revision);
            if inner.config.target != config.target {
                inner.phase = Phase::Closed { failures: 0 };
                inner.generation += 1;
            }
            inner.config = config;
        });
    }

    /// A permit to send one request to `target`, or `None` when the
    /// breaker refuses (rules 1 to 3, 7).
    pub fn ask(self: &Arc<Self>, target: u64) -> Option<Permit> {
        let granted = self.with(|inner, now| match inner.phase {
            _ if target != inner.config.target => Some((None, false)),
            Phase::Closed { .. } => Some((Some(inner.generation), false)),
            Phase::Open { until } if now < until => None,
            Phase::Open { .. } => {
                inner.phase = Phase::Probing {
                    deadline: now + inner.config.probe_limit,
                };
                Some((Some(inner.generation), true))
            }
            Phase::Probing { .. } => None,
        });
        granted.map(|(generation, probe)| Permit {
            breaker: self.clone(),
            generation,
            probe,
            answered: false,
        })
    }

    fn answer(&self, generation: Option<u64>, outcome: Outcome) {
        self.with(|inner, now| {
            // Rules 5 and 7.
            if generation != Some(inner.generation) {
                return;
            }
            let success = match outcome {
                Outcome::Success => true,
                Outcome::Failure => false,
                // Rule 8.
                Outcome::Cancelled => {
                    if let Phase::Probing { .. } = inner.phase {
                        inner.phase = Phase::Open { until: now };
                    }
                    return;
                }
            };
            match inner.phase {
                Phase::Closed { failures } => {
                    if success {
                        inner.phase = Phase::Closed { failures: 0 };
                    } else {
                        let failures = failures.saturating_add(1);
                        if failures >= inner.config.failures {
                            inner.open(now);
                        } else {
                            inner.phase = Phase::Closed { failures };
                        }
                    }
                }
                Phase::Probing { .. } => {
                    if success {
                        inner.phase = Phase::Closed { failures: 0 };
                    } else {
                        inner.open(now);
                    }
                }
                // Opening starts a new generation, so no current permit
                // can answer here.
                Phase::Open { .. } => {}
            }
        });
    }

    pub fn state(&self) -> State {
        self.with(|inner, now| inner.state(now))
    }

    /// Whether [`Breaker::ask`] for `target` would grant a permit now,
    /// without asking: closed, another target, or open with its time over
    /// and no probe out. A half-open breaker whose probe is out refuses.
    pub fn would_grant(&self, target: u64) -> bool {
        self.with(|inner, now| {
            target != inner.config.target
                || match inner.phase {
                    Phase::Closed { .. } => true,
                    Phase::Open { until } => now >= until,
                    Phase::Probing { .. } => false,
                }
        })
    }

    /// Shows the state to the metrics again: the gauge follows time (open
    /// becomes half-open) and the mode (`active: false` when the mode does
    /// not use Rspamd, which shows closed). Call it before the metrics are
    /// read and when the settings change.
    pub fn publish(&self, active: bool) {
        if active {
            self.state();
        } else if let Some(metrics) = &self.metrics {
            metrics.breaker(State::Closed.gauge());
        }
    }

    #[cfg(test)]
    pub(crate) fn debug(&self) -> (Phase, u64) {
        self.with(|inner, _| (inner.phase, inner.generation))
    }
}

/// Leave to send one request. Report the answer with [`Permit::succeeded`]
/// or [`Permit::failed`]; dropping it unanswered is a cancellation (rule 8).
pub struct Permit {
    breaker: Arc<Breaker>,
    /// `None`: detached, for another target (rule 7).
    generation: Option<u64>,
    probe: bool,
    answered: bool,
}

impl Permit {
    pub fn is_probe(&self) -> bool {
        self.probe
    }

    /// Whether the answer will count (rule 7).
    pub fn is_detached(&self) -> bool {
        self.generation.is_none()
    }

    pub fn succeeded(mut self) {
        self.answered = true;
        self.breaker.answer(self.generation, Outcome::Success);
    }

    pub fn failed(mut self) {
        self.answered = true;
        self.breaker.answer(self.generation, Outcome::Failure);
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        if !self.answered {
            self.breaker.answer(self.generation, Outcome::Cancelled);
        }
    }
}

#[cfg(test)]
mod tests;
