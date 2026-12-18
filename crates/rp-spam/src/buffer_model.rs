//! A model test of [`Buffer`] (rp-mail's writer task around it, and the
//! store's application of deliveries): a few texts are sent by several
//! senders, each sender's copy presented again and again (a sending server
//! retries after a temporary failure, at another time, to another node),
//! authenticated copies are replayed from other networks (DKIM replay),
//! reports name specific presentations through the real `X-Spam-Copy`
//! tokens, and tokens are moved into other messages and organizations; several nodes record the presentations,
//! flush, crash and restart, their wall clocks jump (their monotonic
//! clocks, which the buffer waits by, do not), and a fake store applies
//! batches in any order, late, after their sender gave up on them, or
//! never, counting each message once per key as the SQL of migration 0032
//! does. Every rule of the buffer and of the counters' arithmetic is
//! checked after every step. A failure prints the seed and the trace.
//!
//! Values carry the ids of the presentations they hold, so the model can
//! tell what was lost from what was applied, and the decayed counters are
//! compared with the sum over the messages they count.
//!
//! `RP_MODEL_SEEDS=n` runs more seeds.

use super::*;
use crate::campaign;
use crate::reputation::{self, SHORT_HALF_LIFE_DAYS, combine, half_life_secs, token};
use std::collections::{BTreeMap, BTreeSet};

const HALF_LIFE_DAYS: f64 = 0.01;
const NODES: usize = 3;
/// Texts, each sent by every sender: a copy is (text, sender), presented
/// many times.
const BODIES: u64 = 3;
const SENDERS: u64 = 6;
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

/// What the model's values hold: the first presentation of a message
/// (the real [`First`]) and the ids of every presentation merged in.
#[derive(Clone, Debug)]
struct Value {
    first: First<Vec<u8>>,
    ids: BTreeSet<u64>,
    /// A presentation merged twice into one value.
    overlap: bool,
}

impl Merge for Value {
    fn merge(&mut self, other: Self) {
        self.first.merge(other.first);
        self.overlap |= other.overlap || !self.ids.is_disjoint(&other.ids);
        self.ids.extend(other.ids);
    }
    fn updates(&self) -> u64 {
        self.first.updates()
    }
}

/// A copy `m` is text `m / SENDERS` from sender `m % SENDERS`.
fn body(m: u64) -> u64 {
    m / SENDERS
}

fn sender(m: u64) -> u64 {
    m % SENDERS
}

/// Who the senders are: `(envelope, From, network, authenticated)`.
/// Senders 0 and 2 authenticate; the others do not, and differ from each
/// other in one part only (1 and 3 in the network, 3 and 5 in the From, 3
/// and 4 in the envelope), so a copy id that leaves a part out merges two
/// senders' copies.
fn identity(s: u64) -> (&'static str, &'static str, u8, bool) {
    match s {
        0 => ("bounce@a.test", "news@a.test", 10, true),
        1 => ("bounce@b.test", "x@b.test", 11, false),
        2 => ("bounce@c.test", "news@c.test", 12, true),
        3 => ("bounce@b.test", "x@b.test", 13, false),
        4 => ("other@b.test", "x@b.test", 13, false),
        _ => ("bounce@b.test", "y@b.test", 13, false),
    }
}

/// The copy id: the real [`reputation::copy_id`] of the text's digest and
/// the sender's envelope, From and network (or authenticated domain).
/// Every presentation of a copy has the same id, whatever network an
/// authenticated sender (or a replayer) presents it from.
fn copy_key(m: u64) -> [u8; 32] {
    let (envelope, author, own, authenticated) = identity(sender(m));
    let domain = author.rsplit_once('@').map(|(_, d)| d);
    reputation::copy_id(
        &digest(m),
        envelope,
        Some(std::net::IpAddr::from([198, 51, own, 7])),
        Some(author),
        domain.filter(|_| authenticated),
    )
}

/// The message digest of a copy: its text's (same text, same Message-ID).
fn digest(m: u64) -> [u8; 32] {
    [body(m) as u8; 32]
}

/// The organization the model's recipients belong to, and another.
const ORG: &str = "o";
const OTHER_ORG: &str = "p";
const TOKEN_KEY: [u8; 32] = [9; 32];

/// The network key of a presentation (100 + network).
fn network_key(net: u8) -> u8 {
    100 + net
}

/// The token a stored presentation carries.
fn token_of(m: u64, net: u8) -> String {
    token::stamp(
        &TOKEN_KEY,
        &copy_key(m),
        &token::network(&TOKEN_KEY, Some(&[network_key(net)]), ORG),
        1_800_000_000 + m as i64,
        ORG,
        &digest(m),
    )
}

/// The counter keys of a copy: its sender's two.
fn keys_of(m: u64) -> Vec<u8> {
    vec![sender(m) as u8, 10 + (sender(m) % 2) as u8]
}

/// The campaign a copy belongs to: its text's.
fn target_of(m: u64) -> u64 {
    body(m)
}

fn sender_hash(m: u64) -> u32 {
    (sender(m).wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 32) as u32
}

fn authenticated(m: u64) -> bool {
    identity(sender(m)).3
}

/// The bottom-k sketch of some messages' senders, computed from scratch.
fn sketch_of(messages: impl Iterator<Item = u64>) -> Vec<u32> {
    let all: BTreeSet<u32> = messages.map(sender_hash).collect();
    all.into_iter().take(campaign::SKETCH).collect()
}

/// A stored counter row, merged as the SQL of migration 0032 merges.
#[derive(Clone, Debug)]
struct Row {
    messages: f64,
    short: f64,
    at: i64,
    first_seen: i64,
    /// What it counts: `(copy, 255)` for a copy's address and domain keys,
    /// `(copy, network)` for a network key.
    counted: BTreeSet<(u64, u8)>,
}

/// The buffer's key: the copy and the presenting network.
type Presentation = ([u8; 32], u8);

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
    entries: Arc<Vec<(Presentation, Value)>>,
    state: State,
    /// The sender still waits for this answer.
    awaited: bool,
}

struct Node {
    buffer: Buffer<Presentation, Value>,
    life: u64,
    /// Wall clock minus real time; jumps.
    offset: i64,
    /// Monotonic clock minus real time; fixed per process.
    mono: i64,
    /// Model bookkeeping, independent of the buffer's.
    accepted: BTreeSet<u64>,
    given_up: BTreeSet<u64>,
    open_keys: BTreeSet<Presentation>,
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
    /// Campaign rows by target, merged as the SQL merges.
    campaigns: BTreeMap<u64, campaign::Delta>,
    /// When each copy was counted (the presentation the store applied).
    delivered: BTreeMap<u64, i64>,
    /// When each (copy, network) was counted for its network.
    delivered_nets: BTreeMap<(u64, u8), i64>,
    /// The store's deliveries: copy ids with their copy, and the
    /// (copy id, network) pairs.
    stored: BTreeMap<[u8; 32], u64>,
    stored_nets: BTreeSet<Presentation>,
    /// Which presentation is of which copy, from which network.
    message_of: BTreeMap<u64, (u64, u8)>,
    /// Reports the model's reporters made, by (reporter, copy reference).
    claims: BTreeSet<(u64, [u8; 16])>,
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
            campaigns: BTreeMap::new(),
            delivered: BTreeMap::new(),
            delivered_nets: BTreeMap::new(),
            stored: BTreeMap::new(),
            stored_nets: BTreeSet::new(),
            claims: BTreeSet::new(),
            message_of: BTreeMap::new(),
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

    /// A message is presented to node `n` (again, perhaps).
    fn record(&mut self, n: usize) {
        let id = self.next_id;
        self.next_id += 1;
        let message = self.rng.below(BODIES * SENDERS);
        let (now, wall) = (self.now(n), self.wall(n));
        // An authenticated copy comes from one of three networks: a retry
        // from another egress, or a replay; an unauthenticated one from
        // its own.
        let (_, _, own, authenticated) = identity(sender(message));
        let net = if authenticated {
            20 + self.rng.below(3) as u8
        } else {
            own
        };
        self.message_of.insert(id, (message, net));
        let mut keys = keys_of(message);
        keys.push(network_key(net));
        let value = Value {
            first: First::new(wall, keys),
            ids: BTreeSet::from([id]),
            overlap: false,
        };
        let key = (copy_key(message), net);
        let accepted = self.nodes[n].buffer.record(key, value, now);
        self.log(format!(
            "node {n} records #{id}, message {message} at wall {wall}: {accepted}"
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

    /// The store acts on a travelling request: each message once, the
    /// first presentation that reaches it.
    fn arrive(&mut self, r: usize) {
        self.requests[r].state = State::Applied;
        let id = self.requests[r].id.clone();
        self.log(format!("store applies batch {id}"));
        let entries = self.requests[r].entries.clone();
        let (long, short) = (
            half_life_secs(HALF_LIFE_DAYS),
            half_life_secs(SHORT_HALF_LIFE_DAYS),
        );
        for ((copy, net), value) in entries.iter() {
            let Some(first) = value.ids.iter().next() else {
                continue;
            };
            let (message, presented) = self.message_of[first];
            if value.overlap {
                self.fail(format!(
                    "a value of copy {message} holds a presentation twice"
                ));
            }
            if value
                .ids
                .iter()
                .any(|p| self.message_of[p] != (message, presented))
                || presented != *net
            {
                self.fail(format!(
                    "copy {message} from {net} holds another presentation (another sender's or network's?)"
                ));
            }
            let at = value.first.at;
            // The store counts a copy's keys once and its network once per
            // network, as the SQL does.
            let mut count = Vec::new();
            if !self.stored.contains_key(copy) {
                self.stored.insert(*copy, message);
                self.delivered.insert(message, at);
                count.extend(
                    value
                        .first
                        .value
                        .iter()
                        .filter(|k| **k < 100)
                        .map(|k| (*k, (message, 255))),
                );
                let one = campaign::Delta::one(sender_hash(message), authenticated(message), at);
                match self.campaigns.get_mut(&target_of(message)) {
                    Some(row) => row.merge(one),
                    None => {
                        self.campaigns.insert(target_of(message), one);
                    }
                }
            }
            if self.stored_nets.insert((*copy, *net)) {
                self.delivered_nets.insert((message, *net), at);
                count.extend(
                    value
                        .first
                        .value
                        .iter()
                        .filter(|k| **k >= 100)
                        .map(|k| (*k, (message, *net))),
                );
            }
            for (key, unit) in count {
                let row = self.rows.entry(key).or_insert(Row {
                    messages: 0.0,
                    short: 0.0,
                    at,
                    first_seen: at,
                    counted: BTreeSet::new(),
                });
                if !row.counted.insert(unit) {
                    self.failure
                        .get_or_insert(format!("{unit:?} counted twice for key {key}"));
                }
                row.messages = combine(row.messages, row.at, 1.0, at, long);
                row.short = combine(row.short, row.at, 1.0, at, short);
                row.at = row.at.max(at);
                row.first_seen = row.first_seen.min(at);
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

    /// A user reports a presentation the store has, through the token
    /// its stored copy carries: the report must reach that copy's sender
    /// and that presentation's network, and one reporter counts once per
    /// copy.
    fn report(&mut self) {
        let delivered: Vec<(u64, u8)> = self.delivered_nets.keys().copied().collect();
        if delivered.is_empty() {
            return;
        }
        let (m, net) = delivered[self.rng.below(delivered.len() as u64) as usize];
        let reporter = self.rng.below(3);
        let Some(token::Named {
            reference,
            network,
            identity,
            delivered,
        }) = token::verify(&TOKEN_KEY, &token_of(m, net), ORG, &digest(m))
        else {
            self.fail(format!("the token of copy {m} from {net} does not verify"));
            return;
        };
        // An administrator's claim: this copy's identity from any network,
        // and no other stored copy's.
        let same: Vec<u64> = self
            .stored
            .iter()
            .filter(|(copy, _)| token::identity(&TOKEN_KEY, copy) == identity)
            .map(|(_, m)| *m)
            .collect();
        if identity != token::identity(&TOKEN_KEY, &copy_key(m))
            || same != [m]
            || delivered != 1_800_000_000 + m as i64
        {
            self.fail(format!(
                "the token of copy {m} from {net} names the identity of copies {same:?}"
            ));
        }
        // What the store finds: the copy with this reference, and of its
        // networks the one the token names.
        let copies: Vec<u64> = self
            .stored
            .iter()
            .filter(|(copy, _)| token::reference(&TOKEN_KEY, copy, ORG) == reference)
            .map(|(_, m)| *m)
            .collect();
        let nets: Vec<u8> = self
            .stored_nets
            .iter()
            .filter(|(copy, _)| token::reference(&TOKEN_KEY, copy, ORG) == reference)
            .map(|(_, n)| *n)
            .filter(|n| token::network(&TOKEN_KEY, Some(&[network_key(*n)]), ORG) == network)
            .collect();
        let first = self.claims.insert((reporter, reference));
        self.log(format!(
            "reporter {reporter} reports copy {m} from {net}: copies {copies:?}, networks {nets:?}, counted {first}"
        ));
        if copies != [m] || nets != [net] {
            self.fail(format!(
                "a report of copy {m} (sender {}) from network {net} reaches copies {copies:?}, networks {nets:?}",
                sender(m)
            ));
        }
    }

    /// A user moves a stored copy's token into another message, or the
    /// token reaches another organization: it names nothing.
    fn move_token(&mut self) {
        let delivered: Vec<(u64, u8)> = self.delivered_nets.keys().copied().collect();
        if delivered.is_empty() {
            return;
        }
        let (m, net) = delivered[self.rng.below(delivered.len() as u64) as usize];
        let moved = token_of(m, net);
        let other_text = digest(m + SENDERS * (1 + self.rng.below(BODIES - 1)));
        let other_text = if other_text == digest(m) {
            [255; 32]
        } else {
            other_text
        };
        self.log(format!("a user moves the token of copy {m} from {net}"));
        if token::verify(&TOKEN_KEY, &moved, ORG, &other_text).is_some()
            || token::verify(&TOKEN_KEY, &moved, OTHER_ORG, &digest(m)).is_some()
        {
            self.fail(format!(
                "the token of copy {m} verifies in another message or organization"
            ));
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
            90..=91 => self.jump(n),
            92 => self.report(),
            93 => self.move_token(),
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
            // Every presentation is waiting, or its message was counted
            // (by it or another), or its batch was given up.
            let missing: Vec<u64> = node
                .accepted
                .iter()
                .filter(|id| {
                    !held.contains(id)
                        && !self.delivered_nets.contains_key(&self.message_of[id])
                        && !node.given_up.contains(id)
                })
                .copied()
                .collect();
            if !missing.is_empty() {
                self.fail(format!("node {n} lost presentations {missing:?} (rule 2)"));
            }
        }
        let (long, short) = (
            half_life_secs(HALF_LIFE_DAYS),
            half_life_secs(SHORT_HALF_LIFE_DAYS),
        );
        let mut problem = None;
        for (key, row) in &self.rows {
            let at_of = |(m, net): &(u64, u8)| {
                if *net == 255 {
                    self.delivered[m]
                } else {
                    self.delivered_nets[&(*m, *net)]
                }
            };
            let expect = |half_life: f64| -> f64 {
                row.counted
                    .iter()
                    .map(|unit| reputation::decay(1.0, row.at - at_of(unit), half_life))
                    .sum()
            };
            let (messages, shorts) = (expect(long), expect(short));
            let tolerance = 1e-6 + 1e-9 * row.counted.len() as f64;
            let first = row.counted.iter().map(at_of).min().unwrap_or(0);
            let latest = row.counted.iter().map(at_of).max().unwrap_or(0);
            // A copy's keys once per copy; a network key once per copy it
            // presented.
            let should: BTreeSet<(u64, u8)> = if *key < 100 {
                self.delivered
                    .keys()
                    .filter(|m| keys_of(**m).contains(key))
                    .map(|m| (*m, 255))
                    .collect()
            } else {
                self.delivered_nets
                    .keys()
                    .filter(|(_, net)| network_key(*net) == *key)
                    .copied()
                    .collect()
            };
            if row.counted != should {
                problem = Some(format!(
                    "key {key} counts {:?}, not {should:?}",
                    row.counted
                ));
            } else if (row.messages - messages).abs() > tolerance
                || (row.short - shorts).abs() > tolerance
            {
                problem = Some(format!(
                    "key {key}: decayed counters {}/{} but the messages say {messages}/{shorts} (rule 3 of reputation)",
                    row.messages, row.short
                ));
            } else if row.first_seen != first || row.at != latest {
                problem = Some(format!(
                    "key {key}: times {}/{} instead of {first}/{latest}",
                    row.first_seen, row.at
                ));
            }
        }
        for (target, c) in &self.campaigns {
            let counted: Vec<u64> = self
                .delivered
                .keys()
                .copied()
                .filter(|m| target_of(*m) == *target)
                .collect();
            let at_of = |m: &u64| self.delivered[m];
            let first = counted.iter().map(at_of).min().unwrap_or(0);
            let latest = counted.iter().map(at_of).max().unwrap_or(0);
            let unauthenticated: Vec<u64> = counted
                .iter()
                .copied()
                .filter(|m| !authenticated(*m))
                .collect();
            let burst_day = unauthenticated
                .iter()
                .map(|m| campaign::day(at_of(m)))
                .max()
                .unwrap_or(0);
            let burst = sketch_of(
                unauthenticated
                    .iter()
                    .copied()
                    .filter(|m| campaign::day(at_of(m)) == burst_day),
            );
            if c.sightings != counted.len() as u64
                || c.senders != sketch_of(counted.iter().copied())
                || (c.burst_day, &c.burst) != (burst_day, &burst)
                || c.first_seen != first
                || c.last_seen != latest
            {
                problem.get_or_insert(format!(
                    "campaign {target}: counters {c:?} disagree with the messages {counted:?}"
                ));
            }
        }
        if let Some(problem) = problem {
            self.failure.get_or_insert(problem);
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
    let mut presented_again = 0;
    let mut replayed = 0;
    let mut reported = 0;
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
            .requests
            .iter()
            .filter(|r| r.attempt > 1 && r.state == State::Applied)
            .count();
        presented_again += world
            .delivered
            .keys()
            .filter(|m| world.message_of.values().filter(|(x, _)| x == *m).count() > 1)
            .count();
        replayed += world
            .delivered
            .keys()
            .filter(|m| world.delivered_nets.keys().filter(|(x, _)| x == *m).count() > 1)
            .count();
        reported += world.claims.len();
        retried += world.attempts.values().filter(|n| **n > 1).count();
    }
    assert!(gave_up > 0 && applied_late > 0 && retried > 0 && dropped > 0);
    assert!(presented_again > 0 && replayed > 0 && reported > 0);
}
