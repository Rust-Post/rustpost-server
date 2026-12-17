//! The breaker's model test and one direct test per rule and per case
//! found. The model test drives the breaker with a fake clock and a seeded
//! random number generator: requests started in any state, answered in any
//! order, late, failed, dropped (the engine's time limit) or lost for good,
//! with settings of any revision arriving in between. After every step it
//! compares the breaker with a reference model written from the rules in
//! another shape (a set of current requests instead of generation numbers)
//! and checks each rule. A failure prints the seed and the trace; set
//! `BREAKER_SEED` to replay one seed.

use super::*;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};

struct FakeClock(AtomicU64);

impl FakeClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(1_000)))
    }
    fn ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
    fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        Duration::from_millis(self.ms())
    }
}

/// SplitMix64: small, seeded, good enough to pick steps.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

fn config(failures: u32, open_ms: u64, probe_ms: u64, target: u64) -> Config {
    Config {
        failures,
        open: Duration::from_millis(open_ms),
        probe_limit: Duration::from_millis(probe_ms),
        target,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ModelPhase {
    Closed { failures: u32 },
    Open { until: u64 },
    Probing { deadline: u64 },
}

/// The rules, written as directly as possible. A request is current while
/// its id is in `current`; every change of state empties the set.
struct Model {
    phase: ModelPhase,
    config: Config,
    revision: Option<i64>,
    current: BTreeSet<u64>,
}

impl Model {
    fn ms(d: Duration) -> u64 {
        d.as_millis() as u64
    }

    fn expire(&mut self, now: u64) {
        if let ModelPhase::Probing { deadline } = self.phase
            && now >= deadline
        {
            self.reopen(deadline);
        }
    }

    fn reopen(&mut self, at: u64) {
        self.phase = ModelPhase::Open {
            until: at + Self::ms(self.config.open),
        };
        self.current.clear();
    }

    /// `None` refused; `Some(Granted | Probe | Detached)`.
    fn ask(&mut self, now: u64, id: u64, target: u64) -> Option<Grant> {
        self.expire(now);
        if target != self.config.target {
            // Rule 7: neither refused nor counted.
            return Some(Grant::Detached);
        }
        match self.phase {
            ModelPhase::Closed { .. } => {
                self.current.insert(id);
                Some(Grant::Granted)
            }
            ModelPhase::Open { until } if now < until => None,
            ModelPhase::Open { .. } => {
                self.current.clear();
                self.current.insert(id);
                self.phase = ModelPhase::Probing {
                    deadline: now + Self::ms(self.config.probe_limit),
                };
                Some(Grant::Probe)
            }
            ModelPhase::Probing { .. } => None,
        }
    }

    /// Whether the answer was current.
    fn answer(&mut self, now: u64, id: u64, outcome: Outcome) -> bool {
        self.expire(now);
        if !self.current.remove(&id) {
            return false;
        }
        let success = match outcome {
            Outcome::Success => true,
            Outcome::Failure => false,
            // Rule 8: a cancellation says nothing about Rspamd; a cancelled
            // probe frees its place.
            Outcome::Cancelled => {
                if let ModelPhase::Probing { .. } = self.phase {
                    self.phase = ModelPhase::Open { until: now };
                    self.current.clear();
                }
                return true;
            }
        };
        match self.phase {
            ModelPhase::Closed { failures } => {
                if success {
                    self.phase = ModelPhase::Closed { failures: 0 };
                } else if failures + 1 >= self.config.failures {
                    self.reopen(now);
                } else {
                    self.phase = ModelPhase::Closed {
                        failures: failures + 1,
                    };
                }
            }
            ModelPhase::Probing { .. } => {
                if success {
                    self.phase = ModelPhase::Closed { failures: 0 };
                    self.current.clear();
                } else {
                    self.reopen(now);
                }
            }
            ModelPhase::Open { .. } => panic!("a current request while open"),
        }
        true
    }

    fn configure(&mut self, now: u64, revision: i64, config: Config) {
        self.expire(now);
        if self.revision.is_some_and(|r| revision < r) {
            return;
        }
        self.revision = Some(revision);
        if self.config.target != config.target {
            self.phase = ModelPhase::Closed { failures: 0 };
            self.current.clear();
        }
        self.config = config;
    }

    fn state(&mut self, now: u64) -> State {
        self.expire(now);
        match self.phase {
            ModelPhase::Closed { .. } => State::Closed,
            ModelPhase::Open { until } if now < until => State::Open,
            _ => State::HalfOpen,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Grant {
    Granted,
    Probe,
    Detached,
}

fn grant_of(permit: &Permit) -> Grant {
    if permit.is_detached() {
        Grant::Detached
    } else if permit.is_probe() {
        Grant::Probe
    } else {
        Grant::Granted
    }
}

fn phase_of(phase: Phase) -> ModelPhase {
    let ms = |d: Duration| d.as_millis() as u64;
    match phase {
        Phase::Closed { failures } => ModelPhase::Closed { failures },
        Phase::Open { until } => ModelPhase::Open { until: ms(until) },
        Phase::Probing { deadline } => ModelPhase::Probing {
            deadline: ms(deadline),
        },
    }
}

struct Flight {
    id: u64,
    probe: bool,
    permit: Permit,
}

struct Run {
    seed: u64,
    trace: Vec<String>,
}

impl Run {
    fn fail(&self, what: String) -> ! {
        let start = self.trace.len().saturating_sub(80);
        panic!(
            "breaker model: {what}\nseed {} (replay with BREAKER_SEED={})\nlast steps:\n{}",
            self.seed,
            self.seed,
            self.trace[start..].join("\n")
        );
    }
}

fn run_model(seed: u64, steps: usize) {
    let mut rng = Rng(seed);
    let clock = FakeClock::new();
    let metrics = Arc::new(Metrics::default());
    let first = config(3, 2_000, 500, 1);
    let breaker = Breaker::with_clock(first.clone(), clock.clone(), Some(metrics.clone()));
    let mut model = Model {
        phase: ModelPhase::Closed { failures: 0 },
        config: first,
        revision: None,
        current: BTreeSet::new(),
    };
    let mut run = Run {
        seed,
        trace: Vec::new(),
    };
    let mut flights: Vec<Flight> = Vec::new();
    let mut next_id = 0u64;
    let mut revision = 0i64;
    for step in 0..steps {
        let now = clock.ms();
        let roll = rng.below(100);
        let mut ticked = false;
        let mut answered = false;
        if roll < 30 {
            let ms = match rng.below(10) {
                0 => rng.below(Model::ms(model.config.open) * 2 + 1),
                1 => rng.below(Model::ms(model.config.probe_limit) * 2 + 1),
                _ => rng.below(200),
            };
            clock.advance(ms);
            ticked = true;
            run.trace.push(format!("{step}: t={now} tick +{ms}ms"));
        } else if roll < 58 {
            next_id += 1;
            let id = next_id;
            // Mostly the current target; sometimes a message still
            // analyzed with older settings.
            let target = if rng.chance(15) {
                1 + rng.below(3)
            } else {
                model.config.target
            };
            let before = breaker.debug();
            let real = breaker.ask(target);
            let expected = model.ask(now, id, target);
            let got = real.as_ref().map(grant_of);
            run.trace.push(format!(
                "{step}: t={now} ask #{id} for target {target} -> {got:?}"
            ));
            if got != expected {
                run.fail(format!(
                    "rules 1-3, 7: ask #{id} gave {got:?}, the rules say {expected:?}"
                ));
            }
            if got == Some(Grant::Detached) && breaker.debug() != before {
                run.fail(format!("rule 7: a detached ask changed {before:?}"));
            }
            if let Some(permit) = real {
                flights.push(Flight {
                    id,
                    probe: permit.is_probe(),
                    permit,
                });
            }
        } else if roll < 85 && !flights.is_empty() {
            // Answers come in any order.
            let at = rng.below(flights.len() as u64) as usize;
            let flight = flights.swap_remove(at);
            let success = rng.chance(50);
            let how = rng.below(10);
            let before = breaker.debug();
            let outcome = match how {
                0..=7 if success => Outcome::Success,
                0..=7 => Outcome::Failure,
                // The engine's deadline or a closed session (rule 8).
                _ => Outcome::Cancelled,
            };
            let counted = model.answer(now, flight.id, outcome);
            // A cancellation is no answer: thresholds apply from the next.
            answered = counted && outcome != Outcome::Cancelled;
            let verb = match outcome {
                Outcome::Success => "succeeds",
                Outcome::Failure => "fails",
                Outcome::Cancelled => "is cancelled",
            };
            run.trace.push(format!(
                "{step}: t={now} #{}{} {verb}{}",
                flight.id,
                if flight.probe { " (probe)" } else { "" },
                if counted { "" } else { " (stale)" }
            ));
            match outcome {
                Outcome::Success => flight.permit.succeeded(),
                Outcome::Failure => flight.permit.failed(),
                Outcome::Cancelled => drop(flight.permit),
            }
            if !counted && breaker.debug() != before {
                run.fail(format!(
                    "rule 5: the stale answer of #{} changed {before:?} into {:?}",
                    flight.id,
                    breaker.debug()
                ));
            }
        } else if roll < 88 && !flights.is_empty() {
            // Lost for good: never answered, never dropped.
            let at = rng.below(flights.len() as u64) as usize;
            let flight = flights.swap_remove(at);
            run.trace
                .push(format!("{step}: t={now} #{} is lost", flight.id));
            std::mem::forget(flight.permit);
        } else {
            let wanted = revision + rng.below(6) as i64 - 3;
            revision = revision.max(wanted);
            let target = if rng.chance(20) {
                1 + rng.below(3)
            } else {
                model.config.target
            };
            let next = config(
                1 + rng.below(4) as u32,
                500 + rng.below(4_000),
                100 + rng.below(2_000),
                target,
            );
            run.trace.push(format!(
                "{step}: t={now} settings r{wanted}: failures {}, open {:?}, probe {:?}, target {}",
                next.failures, next.open, next.probe_limit, next.target
            ));
            breaker.configure(wanted, next.clone());
            model.configure(now, wanted, next);
        }

        // Every rule, after every step.
        let now = clock.ms();
        if !ticked {
            let gauge = metrics.snapshot().breaker_state;
            let state = breaker.with(|inner, now| inner.state(now)).gauge();
            if gauge != state {
                run.fail(format!(
                    "metrics: the gauge shows {gauge}, the breaker is {state}"
                ));
            }
        }
        let expected = model.state(now);
        let state = breaker.state();
        if state != expected {
            run.fail(format!(
                "the breaker is {state:?}, the rules say {expected:?}"
            ));
        }
        let (phase, _) = breaker.debug();
        if phase_of(phase) != model.phase {
            run.fail(format!(
                "the breaker holds {:?}, the rules say {:?}",
                phase_of(phase),
                model.phase
            ));
        }
        // New thresholds apply from the next answer (rule 6).
        if let ModelPhase::Closed { failures } = model.phase
            && answered
            && failures >= model.config.failures
        {
            run.fail(format!(
                "rule 1: closed with {failures} consecutive failures"
            ));
        }
        let probes = flights
            .iter()
            .filter(|f| model.current.contains(&f.id) && f.probe)
            .count();
        if probes > 1 {
            run.fail(format!("rule 3: {probes} probes out at once"));
        }
    }
    // Lost permits are leaked on purpose; the rest answer by dropping.
    drop(flights);
}

#[test]
fn model_test_holds_every_rule_after_every_step() {
    if let Some(seed) = std::env::var("BREAKER_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        run_model(seed, 2_000);
        return;
    }
    let seeds: u64 = std::env::var("BREAKER_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(400);
    for seed in 0..seeds {
        run_model(seed, 1_000);
    }
}

fn breaker(failures: u32) -> (Arc<Breaker>, Arc<FakeClock>) {
    let clock = FakeClock::new();
    let breaker = Breaker::with_clock(config(failures, 30_000, 5_000, 1), clock.clone(), None);
    (breaker, clock)
}

#[test]
fn consecutive_failures_open_it_and_a_success_resets_the_count() {
    let (breaker, _) = breaker(3);
    breaker.ask(1).unwrap().failed();
    breaker.ask(1).unwrap().failed();
    breaker.ask(1).unwrap().succeeded();
    breaker.ask(1).unwrap().failed();
    breaker.ask(1).unwrap().failed();
    assert_eq!(breaker.state(), State::Closed);
    breaker.ask(1).unwrap().failed();
    assert_eq!(breaker.state(), State::Open);
    assert!(breaker.ask(1).is_none());
}

#[test]
fn half_open_lets_exactly_one_probe_out() {
    let (breaker, clock) = breaker(1);
    breaker.ask(1).unwrap().failed();
    clock.advance(29_999);
    assert!(breaker.ask(1).is_none(), "rule 2");
    clock.advance(1);
    assert_eq!(breaker.state(), State::HalfOpen);
    let probe = breaker.ask(1).unwrap();
    assert!(probe.is_probe());
    assert!(breaker.ask(1).is_none(), "rule 3");
    probe.succeeded();
    assert_eq!(breaker.state(), State::Closed);
    assert!(!breaker.ask(1).unwrap().is_probe());
}

#[test]
fn a_failed_probe_opens_it_for_another_period_from_the_failure() {
    let (breaker, clock) = breaker(1);
    breaker.ask(1).unwrap().failed();
    clock.advance(30_000);
    let probe = breaker.ask(1).unwrap();
    clock.advance(1_000);
    probe.failed();
    assert_eq!(breaker.state(), State::Open);
    clock.advance(29_999);
    assert!(breaker.ask(1).is_none());
    clock.advance(1);
    assert!(breaker.ask(1).unwrap().is_probe());
}

#[test]
fn a_lost_probe_fails_at_its_time_limit_and_its_late_answer_is_ignored() {
    let (breaker, clock) = breaker(1);
    breaker.ask(1).unwrap().failed();
    clock.advance(30_000);
    let probe = breaker.ask(1).unwrap();
    clock.advance(4_999);
    assert!(breaker.ask(1).is_none());
    clock.advance(1);
    // Open again for 30 s from the end of the probe's 5 s.
    assert_eq!(breaker.state(), State::Open);
    probe.succeeded();
    assert_eq!(breaker.state(), State::Open, "rule 5");
    clock.advance(30_000);
    assert!(breaker.ask(1).unwrap().is_probe());
}

#[test]
fn answers_from_before_the_breaker_opened_change_nothing() {
    let (breaker, clock) = breaker(2);
    let early = breaker.ask(1).unwrap();
    let late_failure = breaker.ask(1).unwrap();
    breaker.ask(1).unwrap().failed();
    breaker.ask(1).unwrap().failed();
    assert_eq!(breaker.state(), State::Open);
    // A request of the closed period answers while open: still open.
    early.succeeded();
    assert_eq!(breaker.state(), State::Open);
    clock.advance(30_000);
    let probe = breaker.ask(1).unwrap();
    probe.succeeded();
    // A failure of the old closed period does not count against the new.
    late_failure.failed();
    assert_eq!(breaker.debug().0, Phase::Closed { failures: 0 });
}

#[test]
fn a_request_from_before_the_probe_does_not_close_it() {
    let (breaker, clock) = breaker(1);
    let old = breaker.ask(1).unwrap();
    breaker.ask(1).unwrap().failed();
    clock.advance(30_000);
    let probe = breaker.ask(1).unwrap();
    old.succeeded();
    assert_eq!(breaker.state(), State::HalfOpen);
    assert!(breaker.ask(1).is_none());
    probe.failed();
    assert_eq!(breaker.state(), State::Open);
}

#[test]
fn a_cancelled_request_does_not_count_and_a_cancelled_probe_frees_its_place() {
    let (breaker, clock) = breaker(2);
    breaker.ask(1).unwrap().failed();
    drop(breaker.ask(1).unwrap());
    drop(breaker.ask(1).unwrap());
    assert_eq!(breaker.debug().0, Phase::Closed { failures: 1 });
    breaker.ask(1).unwrap().failed();
    assert_eq!(breaker.state(), State::Open);
    clock.advance(30_000);
    let probe = breaker.ask(1).unwrap();
    assert!(breaker.ask(1).is_none());
    drop(probe);
    assert_eq!(breaker.state(), State::HalfOpen);
    let probe = breaker.ask(1).unwrap();
    assert!(probe.is_probe());
    probe.succeeded();
    assert_eq!(breaker.state(), State::Closed);
}

#[test]
fn a_request_for_another_target_is_neither_refused_nor_counted() {
    let (breaker, clock) = breaker(1);
    breaker.ask(1).unwrap().failed();
    assert_eq!(breaker.state(), State::Open);
    // A message still analyzed with the old URL is not held back...
    let old = breaker.ask(7).unwrap();
    assert!(old.is_detached());
    old.succeeded();
    assert_eq!(breaker.state(), State::Open);
    clock.advance(30_000);
    // ...and does not take the probe or answer for the current target.
    let other = breaker.ask(7).unwrap();
    let probe = breaker.ask(1).unwrap();
    assert!(probe.is_probe());
    other.failed();
    probe.succeeded();
    assert_eq!(breaker.state(), State::Closed);
    breaker.ask(7).unwrap().failed();
    assert_eq!(breaker.state(), State::Closed);
}

#[test]
fn the_configuration_follows_the_settings() {
    let mut settings = crate::settings::Settings::default();
    settings.rspamd.breaker.failures = 4;
    settings.rspamd.breaker.open_seconds = 12;
    settings.rspamd.timeout_ms = 1_000;
    settings.limits.analyzer_timeout_ms = 3_000;
    let first = Config::from_settings(&settings);
    assert_eq!(first.failures, 4);
    assert_eq!(first.open, Duration::from_secs(12));
    assert_eq!(first.probe_limit, Duration::from_secs(3));
    settings.rspamd.timeout_ms = 9_000;
    assert_eq!(
        Config::from_settings(&settings).probe_limit,
        Duration::from_secs(9)
    );
    settings.rspamd.password = "changed".into();
    assert_eq!(Config::from_settings(&settings).target, first.target);
    settings.rspamd.insecure_tls = true;
    assert_ne!(Config::from_settings(&settings).target, first.target);
    settings.rspamd.insecure_tls = false;
    settings.rspamd.url = "http://10.0.0.2:11333".into();
    assert_ne!(Config::from_settings(&settings).target, first.target);
}

#[test]
fn publishing_follows_time_and_the_mode() {
    let clock = FakeClock::new();
    let metrics = Arc::new(Metrics::default());
    let breaker = Breaker::with_clock(
        config(1, 1_000, 500, 1),
        clock.clone(),
        Some(metrics.clone()),
    );
    breaker.ask(1).unwrap().failed();
    assert_eq!(metrics.snapshot().breaker_state, 2);
    clock.advance(1_000);
    breaker.publish(true);
    assert_eq!(metrics.snapshot().breaker_state, 1);
    breaker.publish(false);
    assert_eq!(metrics.snapshot().breaker_state, 0);
}

#[test]
fn older_settings_never_replace_newer_ones() {
    let (breaker, _) = breaker(1);
    breaker.configure(5, config(3, 30_000, 5_000, 1));
    breaker.configure(4, config(1, 30_000, 5_000, 2));
    // Revision 4 neither reset the target nor lowered the threshold.
    breaker.ask(1).unwrap().failed();
    breaker.ask(1).unwrap().failed();
    assert_eq!(breaker.state(), State::Closed);
    breaker.ask(1).unwrap().failed();
    assert_eq!(breaker.state(), State::Open);
}

#[test]
fn a_new_target_closes_it_and_old_answers_do_not_count() {
    let (breaker, _) = breaker(1);
    let old = breaker.ask(1).unwrap();
    breaker.ask(1).unwrap().failed();
    assert_eq!(breaker.state(), State::Open);
    breaker.configure(2, config(1, 30_000, 5_000, 9));
    assert_eq!(breaker.state(), State::Closed);
    old.failed();
    assert_eq!(breaker.state(), State::Closed);
}

#[test]
fn new_thresholds_apply_from_the_next_answer() {
    let (breaker, _) = breaker(5);
    breaker.ask(1).unwrap().failed();
    breaker.ask(1).unwrap().failed();
    breaker.configure(2, config(2, 30_000, 5_000, 1));
    assert_eq!(breaker.state(), State::Closed);
    breaker.ask(1).unwrap().failed();
    assert_eq!(breaker.state(), State::Open);
}

#[test]
fn the_gauge_follows_the_state() {
    let clock = FakeClock::new();
    let metrics = Arc::new(Metrics::default());
    let breaker = Breaker::with_clock(
        config(1, 1_000, 500, 1),
        clock.clone(),
        Some(metrics.clone()),
    );
    assert_eq!(metrics.snapshot().breaker_state, 0);
    breaker.ask(1).unwrap().failed();
    assert_eq!(metrics.snapshot().breaker_state, 2);
    clock.advance(1_000);
    let probe = breaker.ask(1).unwrap();
    assert_eq!(metrics.snapshot().breaker_state, 1);
    probe.succeeded();
    assert_eq!(metrics.snapshot().breaker_state, 0);
}

/// `would_grant` says what `ask` would do, in every phase, and changes
/// nothing.
#[test]
fn would_grant_matches_ask_and_asks_nothing() {
    let clock = FakeClock::new();
    let breaker = Breaker::with_clock(config(2, 1_000, 500, 7), clock.clone(), None);
    // Closed.
    assert!(breaker.would_grant(7));
    breaker.ask(7).unwrap().failed();
    breaker.ask(7).unwrap().failed();
    // Open, before its time: refuses, as ask does.
    assert!(!breaker.would_grant(7));
    assert!(breaker.ask(7).is_none());
    // Another target is never refused.
    assert!(breaker.would_grant(8));
    clock.advance(1_000);
    // Half-open, probe not out: grants; asking it again changes nothing.
    assert!(breaker.would_grant(7));
    assert!(breaker.would_grant(7));
    assert_eq!(breaker.state(), State::HalfOpen);
    let probe = breaker.ask(7).unwrap();
    assert!(probe.is_probe());
    // Half-open with the probe out: refuses, as ask does.
    assert_eq!(breaker.state(), State::HalfOpen);
    assert!(!breaker.would_grant(7));
    assert!(breaker.ask(7).is_none());
    // The probe's time limit passes: failed at that limit, open again.
    clock.advance(500);
    assert!(!breaker.would_grant(7));
    assert!(breaker.ask(7).is_none());
    clock.advance(1_000);
    assert!(breaker.would_grant(7));
    drop(probe);
    let probe = breaker.ask(7).unwrap();
    probe.succeeded();
    assert!(breaker.would_grant(7));
    assert_eq!(breaker.state(), State::Closed);
}
