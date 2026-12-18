//! The model test of [`Dispatcher`]: a fake network of three AI nodes and a
//! paused clock, driven by a seeded random number generator. Analyses
//! (deliveries and console tests) start at any time; each request's answer
//! is decided by its node's health when it is sent (a score, "busy", an
//! HTTP error, a refused connection, or nothing at all) and arrives when
//! the driver chooses, in any order, late or never; nodes go down, black
//! out, get busy and come back; analyses are abandoned by the engine
//! midway. After every step the rules are checked against what the fake
//! saw, not against the dispatcher's own state:
//!
//! - rule 2: no analysis runs past its budget;
//! - rules 3, 7: a score is returned exactly when an answer with a score
//!   reached a waiting attempt of that analysis, and it is that answer's;
//! - rule 4: no delivery request goes to a node whose breaker is open, an
//!   analysis asks at most [`MAX_ATTEMPTS`] distinct nodes, and after
//!   [`BREAKER_FAILURES`] failures in a row of requests sent since the
//!   node's last success, it gets at most one request per
//!   [`BREAKER_OPEN`] (plus one per abandoned request): no retry storm;
//! - rule 6: abandoned requests do not count;
//! - rule 9: warnings are at least [`WARN_EVERY`] apart and every failed
//!   delivery is covered by one.
//!
//! A failure prints the seed and the trace. `RP_MODEL_SEEDS=n` runs more
//! seeds, `RP_MODEL_SEED=s` one seed.

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use tokio::sync::oneshot;

const NODES: usize = 3;
const STEPS: usize = 260;
/// The settings' longest budget: the most an analysis is given.
const LONGEST: Duration = Duration::from_millis(2_100);

struct TokioClock(tokio::time::Instant);

impl Clock for TokioClock {
    fn now(&self) -> Duration {
        self.0.elapsed()
    }
}

/// SplitMix64.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Health {
    Up,
    /// Refuses connections.
    Down,
    /// Takes requests and never answers.
    Hole,
    /// Up, but answers that it is busy.
    Busy,
    /// Answers HTTP 500.
    Broken,
}

#[derive(Clone, Debug)]
enum Fate {
    Answer(Result<Answer, CallError>),
    Lost,
}

struct CallRecord {
    node: usize,
    analysis: u64,
    test: bool,
    /// Order among calls and events.
    seq: u64,
    fate: Fate,
    tx: Option<oneshot::Sender<Result<Answer, CallError>>>,
    /// The dispatcher read the answer.
    consumed: bool,
    dropped: bool,
}

/// What the dispatcher saw of one node, for the storm bound.
#[derive(Default)]
struct NodeTrack {
    last_success: u64,
    run: u32,
    tripped: Option<Duration>,
    cancels: u64,
    calls_since_trip: u64,
}

struct AnalysisRecord {
    test: bool,
    started: Duration,
    budget: Duration,
    finished: Option<(Duration, Result<PhishingScore, String>)>,
    aborted: bool,
    calls: Vec<u64>,
}

struct World {
    rng: Rng,
    clock: Arc<TokioClock>,
    health: [Health; NODES],
    calls: BTreeMap<u64, CallRecord>,
    analyses: BTreeMap<u64, AnalysisRecord>,
    tracks: Vec<NodeTrack>,
    warnings: Vec<Duration>,
    seq: u64,
    violations: Vec<String>,
    trace: Vec<String>,
    dispatcher: Option<Arc<Dispatcher>>,
}

fn score_of(call: u64) -> PhishingScore {
    PhishingScore {
        fraud: (call % 1000) as f32 / 1000.0,
        spam: (call / 1000 % 1000) as f32 / 1000.0,
        legitimate: 0.0,
    }
}

impl World {
    fn now(&self) -> Duration {
        self.clock.now()
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    fn violation(&mut self, text: String) {
        let at = format!("{:?}: {text}", self.now());
        self.trace.push(format!("VIOLATION {at}"));
        self.violations.push(at);
    }

    /// The dispatcher sends a request.
    fn call(&mut self, node: usize, question: &Question) -> u64 {
        let (analysis, test) = parse(&question.text);
        let id = self.calls.len() as u64 + 1;
        let seq = self.next_seq();
        let now = self.now();
        if !test {
            // Rule 4: never a request to an open breaker.
            let state = self
                .dispatcher
                .as_ref()
                .map(|d| d.breaker(node).state())
                .unwrap_or(State::Closed);
            if state == State::Open {
                self.violation(format!(
                    "call {id} to node {node} while its breaker is open"
                ));
            }
            let track = &mut self.tracks[node];
            if let Some(tripped) = track.tripped {
                track.calls_since_trip += 1;
                let periods =
                    (now.saturating_sub(tripped)).as_millis() / BREAKER_OPEN.as_millis().max(1);
                let allowed = 1 + periods as u64 + track.cancels;
                if track.calls_since_trip > allowed {
                    let calls = track.calls_since_trip;
                    self.violation(format!(
                        "node {node}: {calls} requests since it failed {BREAKER_FAILURES} times \
                         at {tripped:?}, at most {allowed} allowed"
                    ));
                }
            }
        }
        let fate = match self.health[node] {
            Health::Up => {
                if self.rng.chance(85) {
                    Fate::Answer(Ok(Answer::Score(score_of(id))))
                } else if self.rng.chance(50) {
                    Fate::Answer(Ok(Answer::Skipped("busy".into())))
                } else {
                    Fate::Answer(Err(CallError::Status(503)))
                }
            }
            Health::Down => Fate::Answer(Err(CallError::Connect(String::new()))),
            Health::Hole => Fate::Lost,
            Health::Busy => Fate::Answer(Ok(Answer::Skipped("busy".into()))),
            Health::Broken => Fate::Answer(Err(CallError::Status(500))),
        };
        self.trace.push(format!(
            "{now:?} call {id} analysis {analysis} -> node {node} ({:?}) fate {fate:?}",
            self.health[node]
        ));
        let earlier = self.analyses.get(&analysis).map(|a| a.calls.clone());
        if let Some(earlier) = earlier {
            let mut nodes: Vec<usize> = earlier.iter().map(|c| self.calls_node(*c)).collect();
            nodes.push(node);
            if let Some(record) = self.analyses.get_mut(&analysis) {
                record.calls.push(id);
            }
            let distinct: BTreeSet<usize> = nodes.iter().copied().collect();
            if nodes.len() > MAX_ATTEMPTS || distinct.len() != nodes.len() {
                self.violation(format!(
                    "analysis {analysis} asked nodes {nodes:?}: at most {MAX_ATTEMPTS} distinct"
                ));
            }
        }
        self.calls.insert(
            id,
            CallRecord {
                node,
                analysis,
                test,
                seq,
                fate,
                tx: None,
                consumed: false,
                dropped: false,
            },
        );
        id
    }

    fn calls_node(&self, call: u64) -> usize {
        self.calls.get(&call).map(|c| c.node).unwrap_or(usize::MAX)
    }

    /// The dispatcher read the answer of `id`.
    fn consumed(&mut self, id: u64, answer: &Result<Answer, CallError>) {
        let seq = self.next_seq();
        let now = self.now();
        let Some(call) = self.calls.get_mut(&id) else {
            return;
        };
        call.consumed = true;
        let (node, test, call_seq) = (call.node, call.test, call.seq);
        self.trace
            .push(format!("{now:?} call {id} answer read: {answer:?}"));
        if test {
            return;
        }
        match answer {
            Ok(_) => self.success(node, seq),
            Err(_) => self.failure(node, call_seq, now),
        }
    }

    /// The request's future was dropped before its answer: the
    /// dispatcher's time limit (a failure) or the analysis abandoned (a
    /// cancellation).
    fn dropped(&mut self, id: u64) {
        let now = self.now();
        let Some(call) = self.calls.get_mut(&id) else {
            return;
        };
        call.dropped = true;
        call.tx = None;
        let (node, test, call_seq, analysis) = (call.node, call.test, call.seq, call.analysis);
        let aborted = self.analyses.get(&analysis).is_some_and(|a| a.aborted);
        self.trace.push(format!(
            "{now:?} call {id} dropped ({})",
            if aborted { "abandoned" } else { "timed out" }
        ));
        if test {
            return;
        }
        // Rule 6: a timeout of an analysis given less than half the
        // longest budget is a cancellation too.
        let short = self
            .analyses
            .get(&analysis)
            .is_some_and(|a| a.budget < LONGEST / 2);
        if aborted || short {
            let track = &mut self.tracks[node];
            if track.tripped.is_some() {
                track.cancels += 1;
            }
        } else {
            self.failure(node, call_seq, now);
        }
    }

    fn success(&mut self, node: usize, seq: u64) {
        self.tracks[node] = NodeTrack {
            last_success: seq,
            ..NodeTrack::default()
        };
    }

    fn failure(&mut self, node: usize, call_seq: u64, now: Duration) {
        let track = &mut self.tracks[node];
        if call_seq > track.last_success {
            track.run += 1;
            if track.run >= BREAKER_FAILURES && track.tripped.is_none() {
                track.tripped = Some(now);
            }
        }
    }

    fn finished(&mut self, analysis: u64, result: Result<PhishingScore, String>) {
        let now = self.now();
        self.trace
            .push(format!("{now:?} analysis {analysis} finished: {result:?}"));
        if let Some(record) = self.analyses.get_mut(&analysis) {
            record.finished = Some((now, result));
        }
    }

    /// Every rule, after a step.
    fn check(&mut self) {
        let now = self.now();
        let mut found = Vec::new();
        for (id, a) in &self.analyses {
            let deadline = a.started + a.budget;
            match &a.finished {
                None if !a.aborted && now >= deadline => found.push(format!(
                    "analysis {id} still running at {now:?}, past its deadline {deadline:?}"
                )),
                Some((at, _)) if *at > deadline => found.push(format!(
                    "analysis {id} ended at {at:?}, past its deadline {deadline:?}"
                )),
                _ => {}
            }
            if a.aborted {
                continue;
            }
            let Some((at, result)) = &a.finished else {
                continue;
            };
            // Rules 3 and 7: the score of the first answer with one that
            // reached a waiting attempt, and only then.
            let scored = a.calls.iter().find(|c| {
                self.calls.get(c).is_some_and(|call| {
                    call.consumed && matches!(call.fate, Fate::Answer(Ok(Answer::Score(_))))
                })
            });
            match (result, scored) {
                (Ok(score), Some(call)) if *score == score_of(*call) => {}
                (Err(_), None) => {}
                (result, scored) => found.push(format!(
                    "analysis {id} returned {result:?}, but the score read was {:?}",
                    scored.map(|c| score_of(*c))
                )),
            }
            // Rule 9.
            if result.is_err()
                && !a.test
                && !self
                    .warnings
                    .iter()
                    .any(|w| *w <= *at && *at < *w + WARN_EVERY)
            {
                found.push(format!(
                    "analysis {id} failed at {at:?} without a warning since {:?}",
                    at.saturating_sub(WARN_EVERY)
                ));
            }
        }
        for pair in self.warnings.windows(2) {
            if pair[1] < pair[0] + WARN_EVERY {
                found.push(format!("warnings at {:?} and {:?}", pair[0], pair[1]));
            }
        }
        for text in found {
            self.violation(text);
        }
    }
}

fn parse(text: &str) -> (u64, bool) {
    let test = text.ends_with(":t");
    let id = text
        .trim_start_matches('a')
        .split(':')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    (id, test)
}

struct FakeNet(Arc<Mutex<World>>);

fn lock(world: &Mutex<World>) -> std::sync::MutexGuard<'_, World> {
    match world.lock() {
        Ok(w) => w,
        Err(poisoned) => poisoned.into_inner(),
    }
}

struct Pending {
    world: Arc<Mutex<World>>,
    id: u64,
    done: bool,
}

impl Drop for Pending {
    fn drop(&mut self) {
        if !self.done {
            lock(&self.world).dropped(self.id);
        }
    }
}

impl Transport for FakeNet {
    fn call<'a>(
        &'a self,
        node: usize,
        question: &'a Question,
        _limit: Duration,
    ) -> BoxFuture<'a, Result<Answer, CallError>> {
        let (tx, rx) = oneshot::channel();
        let id = {
            let mut world = lock(&self.0);
            let id = world.call(node, question);
            if let Some(call) = world.calls.get_mut(&id) {
                call.tx = Some(tx);
            }
            id
        };
        let world = self.0.clone();
        Box::pin(async move {
            let mut pending = Pending {
                world: world.clone(),
                id,
                done: false,
            };
            let answer = match rx.await {
                Ok(answer) => answer,
                // Never sent: the request is lost.
                Err(_) => std::future::pending().await,
            };
            pending.done = true;
            lock(&world).consumed(id, &answer);
            answer
        })
    }
}

async fn settle_scheduler() {
    // Lets the woken tasks run; time does not move.
    for _ in 0..40 {
        tokio::task::yield_now().await;
    }
}

/// What one run went through.
#[derive(Debug, Default)]
struct Stats {
    scored: usize,
    failed: usize,
    second_attempts: usize,
    trips: usize,
    abandoned: usize,
    timeouts: usize,
    warnings: usize,
}

fn run_seed(seed: u64) -> Result<Stats, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .map_err(|e| e.to_string())?;
    runtime.block_on(async move {
        let clock = Arc::new(TokioClock(tokio::time::Instant::now()));
        let world = Arc::new(Mutex::new(World {
            rng: Rng(seed),
            clock: clock.clone(),
            health: [Health::Up; NODES],
            calls: BTreeMap::new(),
            analyses: BTreeMap::new(),
            tracks: (0..NODES).map(|_| NodeTrack::default()).collect(),
            warnings: Vec::new(),
            seq: 0,
            violations: Vec::new(),
            trace: Vec::new(),
            dispatcher: None,
        }));
        let warn_world = world.clone();
        let dispatcher = Arc::new(
            Dispatcher::new(
                (0..NODES)
                    .map(|i| format!("https://ai{i}.test:8091"))
                    .collect(),
                Arc::new(FakeNet(world.clone())),
                clock.clone(),
                None,
            )
            .with_warn(move |text| {
                let mut w = lock(&warn_world);
                let now = w.now();
                w.trace.push(format!("{now:?} WARN {text}"));
                w.warnings.push(now);
            }),
        );
        lock(&world).dispatcher = Some(dispatcher.clone());
        let mut tasks: BTreeMap<u64, tokio::task::JoinHandle<()>> = BTreeMap::new();
        for _ in 0..STEPS {
            let roll = lock(&world).rng.below(100);
            match roll {
                0..=29 => {
                    let mut w = lock(&world);
                    let id = w.analyses.len() as u64 + 1;
                    let test = w.rng.chance(12);
                    let budget = Duration::from_millis(100 + w.rng.below(2_000));
                    let now = w.now();
                    w.trace.push(format!(
                        "{now:?} analysis {id} starts ({}, budget {budget:?})",
                        if test { "test" } else { "delivery" }
                    ));
                    w.analyses.insert(
                        id,
                        AnalysisRecord {
                            test,
                            started: now,
                            budget,
                            finished: None,
                            aborted: false,
                            calls: Vec::new(),
                        },
                    );
                    drop(w);
                    let (d, world) = (dispatcher.clone(), world.clone());
                    let question = Question {
                        text: format!("a{id}:{}", if test { "t" } else { "d" }),
                        max_tokens: 256,
                    };
                    let purpose = if test {
                        Purpose::Test
                    } else {
                        Purpose::Delivery
                    };
                    tasks.insert(
                        id,
                        tokio::spawn(async move {
                            let result = d.score(&question, budget, LONGEST, purpose, 1).await;
                            lock(&world).finished(id, result);
                        }),
                    );
                }
                30..=59 => {
                    let mut w = lock(&world);
                    let waiting: Vec<u64> = w
                        .calls
                        .iter()
                        .filter(|(_, c)| c.tx.is_some() && matches!(c.fate, Fate::Answer(_)))
                        .map(|(id, _)| *id)
                        .collect();
                    if !waiting.is_empty() {
                        let id = waiting[w.rng.below(waiting.len() as u64) as usize];
                        let now = w.now();
                        if let Some(call) = w.calls.get_mut(&id)
                            && let (Some(tx), Fate::Answer(answer)) = (call.tx.take(), &call.fate)
                        {
                            let _ = tx.send(answer.clone());
                        }
                        w.trace.push(format!("{now:?} answer of call {id} sent"));
                    }
                }
                60..=79 => {
                    let ms = {
                        let mut w = lock(&world);
                        if w.rng.chance(10) {
                            1_000 + w.rng.below(40_000)
                        } else {
                            1 + w.rng.below(400)
                        }
                    };
                    // Sleeping lets the paused clock stop at every timer on the
                    // way, so each fires at its own time.
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    let mut w = lock(&world);
                    let now = w.now();
                    w.trace.push(format!("{now:?} time +{ms} ms"));
                }
                80..=86 => {
                    let mut w = lock(&world);
                    let running: Vec<u64> = w
                        .analyses
                        .iter()
                        .filter(|(_, a)| a.finished.is_none() && !a.aborted)
                        .map(|(id, _)| *id)
                        .collect();
                    if !running.is_empty() {
                        let id = running[w.rng.below(running.len() as u64) as usize];
                        if let Some(a) = w.analyses.get_mut(&id) {
                            a.aborted = true;
                        }
                        let now = w.now();
                        w.trace.push(format!("{now:?} analysis {id} abandoned"));
                        drop(w);
                        if let Some(task) = tasks.get(&id) {
                            task.abort();
                        }
                    }
                }
                _ => {
                    let mut w = lock(&world);
                    let node = w.rng.below(NODES as u64) as usize;
                    let health = match w.rng.below(8) {
                        0..=2 => Health::Up,
                        3 | 4 => Health::Down,
                        5 => Health::Hole,
                        6 => Health::Busy,
                        _ => Health::Broken,
                    };
                    w.health[node] = health;
                    let now = w.now();
                    w.trace.push(format!("{now:?} node {node} is {health:?}"));
                }
            }
            settle_scheduler().await;
            let mut w = lock(&world);
            w.check();
            if !w.violations.is_empty() {
                let trace = w.trace.join("\n");
                let violations = w.violations.join("\n");
                return Err(format!(
                    "seed {seed}:\n{violations}\n--- trace ---\n{trace}"
                ));
            }
        }
        for task in tasks.values() {
            task.abort();
        }
        let w = lock(&world);
        let finished = || w.analyses.values().filter_map(|a| a.finished.as_ref());
        Ok(Stats {
            scored: finished().filter(|(_, r)| r.is_ok()).count(),
            failed: finished().filter(|(_, r)| r.is_err()).count(),
            second_attempts: w.analyses.values().filter(|a| a.calls.len() > 1).count(),
            trips: w
                .trace
                .iter()
                .filter(|t| t.contains("circuit open"))
                .count(),
            abandoned: w.analyses.values().filter(|a| a.aborted).count(),
            timeouts: w
                .trace
                .iter()
                .filter(|t| t.ends_with("(timed out)"))
                .count(),
            warnings: w.warnings.len(),
        })
    })
}

fn seeds() -> Vec<u64> {
    if let Some(seed) = std::env::var("RP_MODEL_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        return vec![seed];
    }
    let count = std::env::var("RP_MODEL_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);
    (1..=count).collect()
}

#[test]
fn the_dispatcher_keeps_its_rules_under_any_interleaving() {
    for seed in seeds() {
        if let Err(failure) = run_seed(seed) {
            panic!("{failure}");
        }
    }
}

#[test]
fn the_model_sees_traffic_of_every_kind() {
    // The fake must reach the cases the rules are about, or the test
    // above proves little.
    let mut total = Stats::default();
    for seed in 1..=60 {
        let stats = run_seed(seed).unwrap_or_else(|failure| panic!("{failure}"));
        total.scored += stats.scored;
        total.failed += stats.failed;
        total.second_attempts += stats.second_attempts;
        total.trips += stats.trips;
        total.abandoned += stats.abandoned;
        total.timeouts += stats.timeouts;
        total.warnings += stats.warnings;
    }
    eprintln!("{total:?}");
    assert!(total.scored > 100, "{total:?}");
    assert!(total.failed > 100, "{total:?}");
    assert!(total.second_attempts > 20, "{total:?}");
    assert!(total.trips > 20, "{total:?}");
    assert!(total.abandoned > 20, "{total:?}");
    assert!(total.timeouts > 20, "{total:?}");
    assert!(total.warnings > 20, "{total:?}");
}
