//! A model test of [`Buffer`] (rp-mail's writer task around it, and the
//! store's batch application): several nodes record sightings, flush,
//! crash and restart, their wall clocks jump (their monotonic clocks, which
//! the buffer waits by, do not), and a fake store applies batches
//! in any order, late, after their sender gave up on them, or never. Every
//! rule of the buffer and of the counters' arithmetic is checked after
//! every step. A failure prints the seed and the trace.
//!
//! The values carry the ids of the sightings they hold, so the store can
//! tell a sighting applied twice from two sightings, and the decayed
//! counters are compared with the sum over the sightings they hold.
//!
//! `RP_MODEL_SEEDS=n` runs more seeds.

use super::*;
use crate::campaign;
use crate::reputation::{self, SHORT_HALF_LIFE_DAYS, combine, half_life_secs};
use std::collections::{BTreeMap, BTreeSet};

const HALF_LIFE_DAYS: f64 = 0.01;
const NODES: usize = 3;
const KEYS: u8 = 6;
const STEPS: usize = 400;

fn config() -> Config {
    Config {
        max_keys: 4,
        flush_keys: 3,
        interval: 30,
        retry_min: 2,
        retry_max: 16,
        max_attempts: 4,
    }
}

/// A deterministic random number generator (SplitMix64).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
}

/// What the model's values hold: the real reputation and campaign deltas,
/// and the ids of the sightings merged into them.
#[derive(Clone, Debug)]
struct Value {
    reputation: reputation::Delta,
    campaign: campaign::Delta,
    ids: BTreeSet<u64>,
    /// A sighting merged twice into one value.
    overlap: bool,
}

impl Merge for Value {
    fn merge(&mut self, other: Self) {
        self.reputation.merge(other.reputation);
        self.campaign.merge(other.campaign);
        self.overlap |= other.overlap || !self.ids.is_disjoint(&other.ids);
        self.ids.extend(other.ids);
    }
    fn updates(&self) -> u64 {
        self.reputation.count
    }
}

/// Senders repeat: thirteen of them.
fn sender_hash(id: u64) -> u32 {
    ((id % 13).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as u32
}

/// The bottom-k sketch of some senders, computed from scratch.
fn sketch_of(ids: impl Iterator<Item = u64>) -> Vec<u32> {
    let all: BTreeSet<u32> = ids.map(sender_hash).collect();
    all.into_iter().take(campaign::SKETCH).collect()
}

fn sighting(id: u64, at: i64) -> Value {
    Value {
        reputation: reputation::Delta::one(at, HALF_LIFE_DAYS),
        campaign: campaign::Delta::one(sender_hash(id), id.is_multiple_of(2), at),
        ids: BTreeSet::from([id]),
        overlap: false,
    }
}

/// A stored row, merged as the SQL of migration 0032 merges.
#[derive(Clone, Debug)]
struct Row {
    messages: f64,
    short: f64,
    at: i64,
    first_seen: i64,
    campaign: campaign::Delta,
    ids: BTreeSet<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// Sent, not yet at the store.
    Travelling,
    /// The store acted on it.
    Applied,
}

struct Request {
    node: usize,
    /// The node's incarnation that sent it.
    life: u64,
    id: String,
    attempt: u32,
    entries: Arc<Vec<(u8, Value)>>,
    state: State,
    /// The sender still waits for this answer.
    awaited: bool,
}

struct Node {
    buffer: Buffer<u8, Value>,
    life: u64,
    /// Wall clock minus real time; jumps.
    offset: i64,
    /// Monotonic clock minus real time; fixed per process.
    mono: i64,
    /// Model bookkeeping, independent of the buffer's.
    accepted: BTreeSet<u64>,
    given_up: BTreeSet<u64>,
    open_keys: BTreeSet<u8>,
    first_open: Option<i64>,
    /// A sealed batch that failed, since when (real time).
    failed_at: Option<i64>,
    sealed_id: Option<String>,
}

struct World {
    rng: Rng,
    seed: u64,
    real: i64,
    nodes: Vec<Node>,
    lives: u64,
    requests: Vec<Request>,
    rows: BTreeMap<u8, Row>,
    applied_batches: BTreeSet<String>,
    applied_ids: BTreeSet<u64>,
    at_of: BTreeMap<u64, i64>,
    attempts: BTreeMap<String, u32>,
    next_id: u64,
    trace: Vec<String>,
    failure: Option<String>,
}

impl World {
    fn new(seed: u64) -> Self {
        let mut world = World {
            rng: Rng(seed),
            seed,
            real: 1_000_000,
            nodes: Vec::new(),
            lives: 0,
            requests: Vec::new(),
            rows: BTreeMap::new(),
            applied_batches: BTreeSet::new(),
            applied_ids: BTreeSet::new(),
            at_of: BTreeMap::new(),
            attempts: BTreeMap::new(),
            next_id: 1,
            trace: Vec::new(),
            failure: None,
        };
        for _ in 0..NODES {
            let node = world.fresh_node();
            world.nodes.push(node);
        }
        world
    }

    fn fresh_node(&mut self) -> Node {
        self.lives += 1;
        Node {
            buffer: Buffer::new(config(), self.lives),
            life: self.lives,
            offset: 0,
            mono: self.rng.below(1 << 40) as i64 - (1 << 39),
            accepted: BTreeSet::new(),
            given_up: BTreeSet::new(),
            open_keys: BTreeSet::new(),
            first_open: None,
            failed_at: None,
            sealed_id: None,
        }
    }

    /// The node's wall clock, which the sightings carry.
    fn wall(&self, n: usize) -> i64 {
        self.real + self.nodes[n].offset
    }

    /// The node's monotonic clock, which the buffer waits by.
    fn now(&self, n: usize) -> i64 {
        self.real + self.nodes[n].mono
    }

    fn fail(&mut self, why: String) {
        if self.failure.is_none() {
            self.failure = Some(why);
        }
    }

    fn log(&mut self, line: String) {
        self.trace.push(line);
    }

    // --- events ------------------------------------------------------------

    fn record(&mut self, n: usize) {
        let id = self.next_id;
        self.next_id += 1;
        let key = self.rng.below(KEYS as u64) as u8;
        let (now, wall) = (self.now(n), self.wall(n));
        self.at_of.insert(id, wall);
        let accepted = self.nodes[n].buffer.record(key, sighting(id, wall), now);
        self.log(format!(
            "node {n} records #{id} key {key} at wall {wall}: {accepted}"
        ));
        if accepted {
            let real = self.real;
            let node = &mut self.nodes[n];
            node.accepted.insert(id);
            node.open_keys.insert(key);
            node.first_open.get_or_insert(real);
        }
    }

    fn poll(&mut self, n: usize, closing: bool) {
        let now = self.now(n);
        let real = self.real;
        let awaited = self
            .requests
            .iter()
            .any(|r| r.node == n && r.life == self.nodes[n].life && r.awaited);
        let node = &self.nodes[n];
        let sealed = node.sealed_id.is_some();
        let open_due = !sealed
            && (node.open_keys.len() >= config().flush_keys
                || node
                    .first_open
                    .is_some_and(|at| real - at >= config().interval));
        let retry_due = sealed
            && node
                .failed_at
                .is_some_and(|at| real - at >= config().retry_max);
        let close_due = closing && (sealed || !node.open_keys.is_empty());
        let batch = self.nodes[n].buffer.next(now, closing);
        self.log(format!(
            "node {n} polls at {now}{}: {:?}",
            if closing { " closing" } else { "" },
            batch.as_ref().map(|b| (&b.id, b.attempt, b.entries.len()))
        ));
        let Some(batch) = batch else {
            if !awaited && (open_due || retry_due || close_due) {
                self.fail(format!(
                    "node {n} has a batch due (open {open_due}, retry {retry_due}, closing \
                     {close_due}) but sends nothing"
                ));
            }
            return;
        };
        if awaited {
            self.fail(format!(
                "node {n} sends {} while a batch is in flight",
                batch.id
            ));
        }
        let attempts = self.attempts.entry(batch.id.clone()).or_insert(0);
        *attempts += 1;
        if *attempts > config().max_attempts {
            let id = batch.id.clone();
            self.fail(format!("batch {id} sent more than max_attempts times"));
        }
        let node = &mut self.nodes[n];
        if node.sealed_id.as_deref() != Some(batch.id.as_str()) {
            // A new batch: the open keys were sealed into it.
            node.sealed_id = Some(batch.id.clone());
            node.open_keys.clear();
            node.first_open = None;
        }
        node.failed_at = None;
        let life = node.life;
        self.requests.push(Request {
            node: n,
            life,
            id: batch.id,
            attempt: batch.attempt,
            entries: batch.entries,
            state: State::Travelling,
            awaited: true,
        });
    }

    /// The store acts on a travelling request.
    fn arrive(&mut self, r: usize) {
        self.requests[r].state = State::Applied;
        let id = self.requests[r].id.clone();
        if !self.applied_batches.insert(id.clone()) {
            self.log(format!("store: batch {id} again, nothing to do"));
            return;
        }
        self.log(format!("store applies batch {id}"));
        let entries = self.requests[r].entries.clone();
        let (long, short) = (
            half_life_secs(HALF_LIFE_DAYS),
            half_life_secs(SHORT_HALF_LIFE_DAYS),
        );
        for (key, value) in entries.iter() {
            if value.overlap {
                self.fail(format!("a value of key {key} holds one sighting twice"));
            }
            for sid in &value.ids {
                if !self.applied_ids.insert(*sid) {
                    self.fail(format!("sighting #{sid} applied twice (batch {id})"));
                }
            }
            let d = &value.reputation;
            match self.rows.get_mut(key) {
                None => {
                    self.rows.insert(
                        *key,
                        Row {
                            messages: d.messages,
                            short: d.short,
                            at: d.at,
                            first_seen: d.first_seen,
                            campaign: value.campaign.clone(),
                            ids: value.ids.clone(),
                        },
                    );
                }
                Some(row) => {
                    row.messages = combine(row.messages, row.at, d.messages, d.at, long);
                    row.short = combine(row.short, row.at, d.short, d.at, short);
                    row.at = row.at.max(d.at);
                    row.first_seen = row.first_seen.min(d.first_seen);
                    row.campaign.merge(value.campaign.clone());
                    row.ids.extend(value.ids.iter().copied());
                }
            }
        }
    }

    /// The sender gets an answer for the request it waits for.
    fn answer(&mut self, r: usize) {
        let request = &self.requests[r];
        let n = request.node;
        if request.life != self.nodes[n].life || !request.awaited {
            return;
        }
        // An applied request may still answer "failed" (the answer was
        // lost, or came after the time limit).
        let answer = if request.state == State::Applied && self.rng.chance(70) {
            Answer::Applied
        } else {
            Answer::Failed
        };
        let (id, attempt, entries) = (request.id.clone(), request.attempt, request.entries.clone());
        self.requests[r].awaited = false;
        let now = self.now(n);
        let outcome = self.nodes[n].buffer.done(&id, attempt, answer, now);
        self.log(format!(
            "node {n} hears {answer:?} for {id}#{attempt}: {outcome:?}"
        ));
        let real = self.real;
        if matches!(outcome, Outcome::Applied { .. }) && answer != Answer::Applied {
            self.fail(format!("node {n} counts {id} applied on {answer:?}"));
        }
        if outcome == Outcome::Stale {
            self.fail(format!("node {n}: the awaited answer for {id} is stale"));
        }
        let node = &mut self.nodes[n];
        match outcome {
            Outcome::Applied { .. } => node.sealed_id = None,
            Outcome::Retry { .. } => node.failed_at = Some(real),
            Outcome::GaveUp { .. } => {
                for (_, value) in entries.iter() {
                    node.given_up.extend(value.ids.iter().copied());
                }
                node.sealed_id = None;
                node.failed_at = None;
            }
            Outcome::Stale => {}
        }
        // A request that timed out may still reach the store later, or
        // never.
        if self.requests[r].state == State::Travelling && self.rng.chance(50) {
            self.requests.swap_remove(r);
        }
    }

    /// An answer for a request its sender no longer waits for.
    fn late_answer(&mut self, r: usize) {
        let request = &self.requests[r];
        let n = request.node;
        if request.life != self.nodes[n].life || request.awaited {
            return;
        }
        let answer = if self.rng.chance(50) {
            Answer::Applied
        } else {
            Answer::Failed
        };
        let (id, attempt) = (request.id.clone(), request.attempt);
        let now = self.now(n);
        let outcome = self.nodes[n].buffer.done(&id, attempt, answer, now);
        self.log(format!(
            "node {n} hears late {answer:?} for {id}#{attempt}: {outcome:?}"
        ));
        if outcome != Outcome::Stale {
            self.fail(format!("a late answer for {id}#{attempt} changed node {n}"));
        }
    }

    fn crash(&mut self, n: usize) {
        self.log(format!("node {n} crashes"));
        let mut node = self.fresh_node();
        // The wall clock does not change with the process.
        node.offset = self.nodes[n].offset;
        self.nodes[n] = node;
    }

    fn jump(&mut self, n: usize) {
        let by = self.rng.below(7200) as i64 - 3600;
        self.nodes[n].offset += by;
        self.log(format!("node {n}'s wall clock jumps {by}s"));
    }

    fn step(&mut self) {
        let n = self.rng.below(NODES as u64) as usize;
        match self.rng.below(100) {
            0..=34 => self.record(n),
            35..=54 => self.poll(n, false),
            55..=62 => {
                if !self.requests.is_empty() {
                    let r = self.rng.below(self.requests.len() as u64) as usize;
                    if self.requests[r].state == State::Travelling {
                        self.arrive(r);
                    }
                }
            }
            63..=72 => {
                if !self.requests.is_empty() {
                    let r = self.rng.below(self.requests.len() as u64) as usize;
                    self.answer(r);
                }
            }
            73..=75 => {
                if !self.requests.is_empty() {
                    let r = self.rng.below(self.requests.len() as u64) as usize;
                    self.late_answer(r);
                }
            }
            76..=89 => {
                let by = self.rng.below(20) as i64;
                self.real += by;
                self.log(format!("time +{by}s"));
            }
            90..=93 => self.jump(n),
            94..=95 => self.crash(n),
            _ => self.poll(n, true),
        }
        // Forget the oldest requests nobody waits for.
        while self.requests.len() > 40 {
            match self.requests.iter().position(|r| !r.awaited) {
                Some(r) => {
                    self.requests.remove(r);
                }
                None => break,
            }
        }
    }

    // --- rules ---------------------------------------------------------------

    fn check(&mut self) {
        for n in 0..NODES {
            let keys = self.nodes[n].buffer.open_keys();
            if keys > config().max_keys {
                self.fail(format!("node {n} holds {keys} keys (rule 3)"));
            }
            let node = &self.nodes[n];
            let mut held = BTreeSet::new();
            for (_, value) in node.buffer.open_values() {
                held.extend(value.ids.iter().copied());
            }
            for (_, value) in node.buffer.sealed_entries().unwrap_or_default() {
                held.extend(value.ids.iter().copied());
            }
            let missing: Vec<u64> = node
                .accepted
                .iter()
                .filter(|id| {
                    !held.contains(id)
                        && !self.applied_ids.contains(id)
                        && !node.given_up.contains(id)
                })
                .copied()
                .collect();
            if !missing.is_empty() {
                self.fail(format!("node {n} lost sightings {missing:?} (rule 2)"));
            }
        }
        let (long, short) = (
            half_life_secs(HALF_LIFE_DAYS),
            half_life_secs(SHORT_HALF_LIFE_DAYS),
        );
        for (key, row) in &self.rows {
            let expect = |half_life: f64| -> f64 {
                row.ids
                    .iter()
                    .map(|id| reputation::decay(1.0, row.at - self.at_of[id], half_life))
                    .sum()
            };
            let (messages, shorts) = (expect(long), expect(short));
            let tolerance = 1e-6 + 1e-9 * row.ids.len() as f64;
            let first = row.ids.iter().map(|id| self.at_of[id]).min().unwrap_or(0);
            let latest = row.ids.iter().map(|id| self.at_of[id]).max().unwrap_or(0);
            let c = &row.campaign;
            let senders = sketch_of(row.ids.iter().copied());
            let unauthenticated: Vec<u64> =
                row.ids.iter().copied().filter(|id| id % 2 == 1).collect();
            let burst_day = unauthenticated
                .iter()
                .map(|id| campaign::day(self.at_of[id]))
                .max()
                .unwrap_or(0);
            let burst = sketch_of(
                unauthenticated
                    .iter()
                    .copied()
                    .filter(|id| campaign::day(self.at_of[id]) == burst_day),
            );
            let problem = if (row.messages - messages).abs() > tolerance
                || (row.short - shorts).abs() > tolerance
            {
                Some(format!(
                    "key {key}: decayed counters {}/{} but the sightings say {messages}/{shorts} (rule 3 of reputation)",
                    row.messages, row.short
                ))
            } else if row.first_seen != first || row.at != latest {
                Some(format!(
                    "key {key}: times {}/{} instead of {first}/{latest}",
                    row.first_seen, row.at
                ))
            } else if c.sightings != row.ids.len() as u64
                || c.senders != senders
                || (c.burst_day, &c.burst) != (burst_day, &burst)
                || c.first_seen != first
                || c.last_seen != latest
            {
                Some(format!(
                    "key {key}: campaign counters {c:?} disagree with the sightings"
                ))
            } else {
                None
            };
            if let Some(problem) = problem {
                self.failure.get_or_insert(problem);
            }
        }
    }
}

fn run(seed: u64) -> Result<(), String> {
    let mut world = World::new(seed);
    for _ in 0..STEPS {
        world.step();
        world.check();
        if let Some(why) = world.failure.take() {
            let tail: Vec<&String> = world.trace.iter().rev().take(60).rev().collect();
            let trace: Vec<&str> = tail.iter().map(|s| s.as_str()).collect();
            return Err(format!(
                "seed {:#x}: {why}\n  {}",
                world.seed,
                trace.join("\n  ")
            ));
        }
    }
    Ok(())
}

#[test]
fn the_buffer_keeps_its_rules_under_any_interleaving() {
    let seeds: u64 = std::env::var("RP_MODEL_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(250);
    let base = std::env::var("RP_MODEL_SEED")
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
    if let Some(seed) = base {
        if let Err(error) = run(seed) {
            panic!("{error}");
        }
        return;
    }
    for i in 0..seeds {
        let seed = 0x5eed_0000 + i;
        if let Err(error) = run(seed) {
            panic!("{error}");
        }
    }
}

/// The model sees what it claims to: batches are given up, retried,
/// applied late, and nodes crash.
#[test]
fn the_model_reaches_the_interesting_states() {
    let mut gave_up = 0;
    let mut applied_late = 0;
    let mut retried = 0;
    let mut dropped = 0;
    for i in 0..60 {
        let mut world = World::new(0xabc0_0000 + i);
        for _ in 0..STEPS {
            world.step();
            for node in &world.nodes {
                dropped += node.buffer.stats().dropped;
            }
        }
        gave_up += world.nodes.iter().map(|n| n.given_up.len()).sum::<usize>();
        applied_late += world
            .attempts
            .iter()
            .filter(|(id, n)| **n > 1 && world.applied_batches.contains(*id))
            .count();
        retried += world.attempts.values().filter(|n| **n > 1).count();
    }
    assert!(gave_up > 0 && applied_late > 0 && retried > 0 && dropped > 0);
}
