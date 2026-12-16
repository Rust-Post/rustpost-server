//! The model test of the feedback worker (CLAUDE.md, "Code that can go
//! wrong by timing"): the real [`round`] against a fake world driven by a
//! seeded random number generator.
//!
//! The world: three accounts in two domains, a few messages each (one
//! shared by two accounts, one that can never be read), two users moving
//! messages in and out of Junk and deleting them, two workers that crash,
//! pause and lose the lease to each other, a clock that jumps hours, and
//! requests that fail before or after they took effect. Every request is a
//! future that takes effect at a random poll and answers at a later one;
//! a crash drops it in between. Listeners fail, lose their answer and
//! panic like any request. The store's training applies rule 2 of the
//! queue exactly as the SQL does (pending, and no later row).
//!
//! Every rule is checked after every step. On a failure the test prints
//! the seed and the trace; `RUSTPOST_MODEL_SEED=<n>` replays one seed and
//! `RUSTPOST_MODEL_SEEDS=<n>` sets how many run.

use super::feedback::{DAY, FeedbackIo, Loaded, MAX_ATTEMPTS, Policy, Prepared, round};
use super::{Owner, key_of};
use crate::{MailError, Result};
use rp_core::{AccountId, EmailId};
use rp_spam::bayes::Scope;
use rp_spam::engine::BoxFuture;
use rp_spam::metrics::Metrics;
use rp_spam::settings::Limits;
use rp_spam::{MessageView, Trained};
use rp_store::StoreError;
use rp_store::spam::{
    BayesScopeKey, BayesScopeOutcome, BayesTrainOutcome, BayesTraining, FEEDBACK_DONE,
    FEEDBACK_FAILED, FEEDBACK_GONE, FEEDBACK_LIMITED, FEEDBACK_PENDING, FEEDBACK_SUPERSEDED,
    FEEDBACK_TRAINED, SpamFeedbackRecord,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

const KEY: [u8; 16] = [9; 16];
const STEPS: usize = 2000;
const ACCOUNTS: usize = 3;
const EMAILS: i64 = 4;
/// Account 0's email that can never be read: a poison row.
const POISON: EmailId = 9;

/// SplitMix64.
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

#[derive(Clone)]
struct Learned {
    label: String,
    hashes: Vec<u64>,
    /// The accounts and sources that trained it.
    provenance: std::collections::HashSet<(AccountId, String)>,
}

struct World {
    rng: Rng,
    now: i64,
    next_id: u64,
    accounts: Vec<(AccountId, String)>,
    /// `None`: deleted.
    messages: HashMap<(usize, EmailId), Option<Arc<Vec<u8>>>>,
    digests: HashMap<(usize, EmailId), Vec<u8>>,
    rows: BTreeMap<String, SpamFeedbackRecord>,
    /// Every state each row has been in.
    history: HashMap<String, Vec<String>>,
    ever_trained: BTreeSet<String>,
    trainings: HashMap<(BayesScopeKey, Vec<u8>), Learned>,
    tokens: HashMap<(BayesScopeKey, u64), (i64, i64)>,
    totals: HashMap<BayesScopeKey, (i64, i64)>,
    lease: Option<usize>,
    /// Workers may take the lease from one that seems gone.
    theft: bool,
    /// Theft was ever allowed: the rules that need one worker at a time
    /// are not checked.
    shared: bool,
    /// Requests fail this often, in percent.
    failures: u64,
    /// Listeners panic this often, in percent.
    panics: u64,
    /// (row, account, email, label) told to the listeners.
    events: Vec<(String, AccountId, EmailId, String)>,
    policy: Policy,
    trace: Vec<String>,
    /// Counts effects, to order them.
    seq: u64,
    /// When each worker last found the lease its own.
    lease_ok: HashMap<usize, u64>,
    /// When each worker last trained.
    last_train: HashMap<usize, u64>,
    /// Rules broken inside an effect, reported by the next check.
    violations: Vec<String>,
}

fn raw_of(account: usize, email: EmailId) -> Vec<u8> {
    // Email 0 of accounts 0 and 2 is the same newsletter.
    let owner = if email == 0 && account == 2 {
        0
    } else {
        account
    };
    format!(
        "Message-ID: <{owner}-{email}@model.test>\r\nSubject: offer {email}\r\n\r\n\
         words of message {owner} {email} cheap pills meeting agenda\r\n"
    )
    .into_bytes()
}

fn backend(what: &str) -> MailError {
    MailError::Store(StoreError::Backend(what.into()))
}

impl World {
    fn new(seed: u64) -> Self {
        let mut rng = Rng(seed);
        let accounts = (0..ACCOUNTS)
            .map(|i| {
                let domain = if i < 2 { "one.test" } else { "two.test" };
                (
                    AccountId(uuid::Uuid::from_u128(i as u128 + 1)),
                    domain.into(),
                )
            })
            .collect();
        let mut messages = HashMap::new();
        let mut digests = HashMap::new();
        for account in 0..ACCOUNTS {
            for email in (0..EMAILS).chain([POISON]) {
                let raw = raw_of(account, email);
                let view = MessageView::parse(&raw, &Limits::default());
                digests.insert((account, email), view.digest.to_vec());
                messages.insert((account, email), Some(Arc::new(raw)));
            }
        }
        let policy = Policy {
            batch: 1 + rng.below(4) as i64,
            daily_limit: 1 + rng.below(4),
            global: rng.chance(50),
        };
        // Half the seeds let workers take the lease from each other.
        let theft = seed % 2 == 1;
        let failures = rng.below(8);
        let panics = rng.below(4);
        Self {
            rng,
            now: 1_000_000,
            next_id: 0,
            accounts,
            messages,
            digests,
            rows: BTreeMap::new(),
            history: HashMap::new(),
            ever_trained: BTreeSet::new(),
            trainings: HashMap::new(),
            tokens: HashMap::new(),
            totals: HashMap::new(),
            lease: None,
            theft,
            shared: theft,
            failures,
            panics,
            events: Vec::new(),
            policy,
            trace: Vec::new(),
            seq: 0,
            lease_ok: HashMap::new(),
            last_train: HashMap::new(),
            violations: Vec::new(),
        }
    }

    fn log(&mut self, line: String) {
        self.trace.push(line);
    }

    fn account_index(&self, account: AccountId) -> usize {
        self.accounts
            .iter()
            .position(|(a, _)| *a == account)
            .unwrap_or(0)
    }

    fn set(&mut self, id: &str, state: &str) {
        if let Some(row) = self.rows.get_mut(id) {
            row.state = state.into();
            if row.processed_at.is_none() && state != FEEDBACK_PENDING {
                row.processed_at = Some(self.now);
            }
            self.history
                .entry(id.into())
                .or_default()
                .push(state.into());
        }
    }

    /// The store's training, as the SQL does it (rule 2 of the queue).
    fn train(&mut self, t: &BayesTraining) -> BayesTrainOutcome {
        let mut account = None;
        if let Some(id) = &t.feedback {
            let Some(row) = self.rows.get(id).cloned() else {
                return BayesTrainOutcome::Stale;
            };
            if row.state != FEEDBACK_PENDING {
                return BayesTrainOutcome::Stale;
            }
            let later = self
                .rows
                .range::<String, _>((
                    std::ops::Bound::Excluded(id.clone()),
                    std::ops::Bound::Unbounded,
                ))
                .any(|(_, r)| r.account == row.account && r.email == row.email);
            if later {
                self.set(id, FEEDBACK_SUPERSEDED);
                return BayesTrainOutcome::Superseded;
            }
            account = Some(row.account);
        }
        let mut outcomes: Vec<BayesScopeOutcome> = Vec::new();
        let mut seen: Vec<BayesScopeKey> = Vec::new();
        for scope in &t.scopes {
            if seen.contains(scope) {
                outcomes.push(outcomes[seen.iter().position(|s| s == scope).unwrap()].clone());
                continue;
            }
            seen.push(scope.clone());
            let key = (scope.clone(), t.digest.clone());
            let outcome = match self.trainings.get(&key).cloned() {
                Some(old) if old.label == t.label => BayesScopeOutcome::Unchanged,
                Some(old) => {
                    for h in &old.hashes {
                        let entry = self.tokens.entry((scope.clone(), *h)).or_default();
                        if old.label == "spam" {
                            entry.0 = (entry.0 - 1).max(0);
                        } else {
                            entry.1 = (entry.1 - 1).max(0);
                        }
                    }
                    let total = self.totals.entry(scope.clone()).or_default();
                    if old.label == "spam" {
                        total.0 = (total.0 - 1).max(0);
                    } else {
                        total.1 = (total.1 - 1).max(0);
                    }
                    BayesScopeOutcome::Corrected
                }
                None => BayesScopeOutcome::Added,
            };
            if outcome != BayesScopeOutcome::Unchanged {
                for h in &t.hashes {
                    let entry = self.tokens.entry((scope.clone(), *h)).or_default();
                    if t.label == "spam" {
                        entry.0 += 1;
                    } else {
                        entry.1 += 1;
                    }
                }
                let total = self.totals.entry(scope.clone()).or_default();
                if t.label == "spam" {
                    total.0 += 1;
                } else {
                    total.1 += 1;
                }
                let mut provenance = self
                    .trainings
                    .get(&key)
                    .map(|l| l.provenance.clone())
                    .unwrap_or_default();
                if let Some(account) = account {
                    provenance.insert((account, t.source.clone()));
                }
                self.trainings.insert(
                    key,
                    Learned {
                        label: t.label.clone(),
                        hashes: t.hashes.clone(),
                        provenance,
                    },
                );
            } else if let (Some(account), Some(learned)) = (account, self.trainings.get_mut(&key)) {
                learned.provenance.insert((account, t.source.clone()));
            }
            outcomes.push(outcome);
        }
        if let Some(id) = &t.feedback {
            let previous = match outcomes.first() {
                Some(BayesScopeOutcome::Corrected) => {
                    Some(if t.label == "spam" { "ham" } else { "spam" })
                }
                Some(BayesScopeOutcome::Unchanged) => Some(t.label.as_str()),
                _ => None,
            };
            if let Some(row) = self.rows.get_mut(id) {
                row.previous = previous.map(str::to_owned);
                row.processed_at = Some(self.now);
            }
            self.set(id, FEEDBACK_TRAINED);
            self.ever_trained.insert(id.clone());
        }
        BayesTrainOutcome::Trained(outcomes)
    }

    /// Every rule, now. `strict` adds the rules that need a single worker
    /// at a time (no lease theft).
    fn check(&self) -> std::result::Result<(), String> {
        let strict = !self.shared;
        if let Some(why) = self.violations.first() {
            return Err(why.clone());
        }
        // Consistency: tokens and totals are what the trainings say.
        let mut want_tokens: HashMap<(&BayesScopeKey, u64), (i64, i64)> = HashMap::new();
        let mut want_totals: HashMap<&BayesScopeKey, (i64, i64)> = HashMap::new();
        for ((scope, _), learned) in &self.trainings {
            let spam = learned.label == "spam";
            for h in &learned.hashes {
                let e = want_tokens.entry((scope, *h)).or_default();
                if spam { e.0 += 1 } else { e.1 += 1 }
            }
            let t = want_totals.entry(scope).or_default();
            if spam { t.0 += 1 } else { t.1 += 1 }
        }
        for ((scope, hash), have) in &self.tokens {
            let want = want_tokens
                .get(&(scope, *hash))
                .copied()
                .unwrap_or_default();
            if *have != want {
                return Err(format!(
                    "token {scope:?} {hash}: {have:?}, trainings say {want:?}"
                ));
            }
        }
        for (scope, have) in &self.totals {
            let want = want_totals.get(scope).copied().unwrap_or_default();
            if *have != want {
                return Err(format!(
                    "totals of {scope:?}: {have:?}, trainings say {want:?}"
                ));
            }
        }
        // Isolation (rule 4 of the queue, docs rule 7).
        for ((scope, _), learned) in &self.trainings {
            for (account, source) in &learned.provenance {
                let domain = &self.accounts[self.account_index(*account)].1;
                let ok = match scope.kind.as_str() {
                    "user" => scope.id == account.to_string(),
                    "domain" => scope.id == *domain,
                    "global" => source != "user" || self.policy.global,
                    _ => false,
                };
                if !ok {
                    return Err(format!("{account} ({source}) trained {scope:?}"));
                }
            }
        }
        // Rows that were superseded, limited or gone never learned.
        for id in &self.ever_trained {
            let Some(states) = self.history.get(id) else {
                continue;
            };
            if states
                .iter()
                .any(|s| s == FEEDBACK_SUPERSEDED || s == FEEDBACK_LIMITED || s == FEEDBACK_GONE)
            {
                return Err(format!("row {id} learned and was also {states:?}"));
            }
        }
        // Indexes, so each check stays linear.
        let told: BTreeSet<&str> = self.events.iter().map(|e| e.0.as_str()).collect();
        let mut heard_last: HashMap<(AccountId, EmailId), &str> = HashMap::new();
        for e in &self.events {
            heard_last.insert((e.1, e.2), e.3.as_str());
        }
        let mut by_email: HashMap<(AccountId, EmailId), Vec<&SpamFeedbackRecord>> = HashMap::new();
        for row in self.rows.values() {
            by_email
                .entry((row.account, row.email))
                .or_default()
                .push(row);
        }
        for (account_index, (account, _)) in self.accounts.iter().enumerate() {
            for email in (0..EMAILS).chain([POISON]) {
                // In id order.
                let Some(rows) = by_email.get(&(*account, email)) else {
                    continue;
                };
                let Some(latest) = rows.last() else {
                    continue;
                };
                // The last explicit action wins (rule 2).
                if latest.state == FEEDBACK_TRAINED || latest.state == FEEDBACK_DONE {
                    let digest = self.digests[&(account_index, email)].clone();
                    let scope = key_of(&Scope::User(account.to_string()));
                    let learned = self
                        .trainings
                        .get(&(scope, digest))
                        .map(|l| l.label.clone());
                    if learned.as_deref() != Some(latest.label.as_str()) {
                        return Err(format!(
                            "{account} email {email}: latest row {} says {}, the user scope holds {learned:?}",
                            latest.id, latest.label
                        ));
                    }
                }
                // The listeners heard of every learned row (rule 6).
                let exists = matches!(self.messages.get(&(account_index, email)), Some(Some(_)));
                for row in rows {
                    if row.state == FEEDBACK_DONE
                        && self.ever_trained.contains(&row.id)
                        && exists
                        && !told.contains(row.id.as_str())
                    {
                        return Err(format!("row {} is done but was never told", row.id));
                    }
                }
                // With one worker, the listeners end where the store does.
                let open = rows
                    .iter()
                    .any(|r| r.state == FEEDBACK_PENDING || r.state == FEEDBACK_TRAINED);
                let learned_last = rows
                    .iter()
                    .rev()
                    .find(|r| self.ever_trained.contains(&r.id));
                if strict
                    && exists
                    && !open
                    && let Some(row) = learned_last
                    && row.state == FEEDBACK_DONE
                {
                    let heard = heard_last.get(&(*account, email)).copied();
                    if heard != Some(row.label.as_str()) {
                        return Err(format!(
                            "{account} email {email}: learned {} last, listeners last heard {heard:?}",
                            row.label
                        ));
                    }
                }
            }
            // The daily limit (rule 3). Two workers that each counted
            // before the other trained may pass it by one.
            {
                let slack = u64::from(!strict);
                let learned = self
                    .rows
                    .values()
                    .filter(|r| {
                        r.account == *account
                            && (r.state == FEEDBACK_TRAINED || r.state == FEEDBACK_DONE)
                            && r.processed_at.is_some_and(|at| at >= self.now - DAY)
                    })
                    .count() as u64;
                if learned > self.policy.daily_limit + slack {
                    return Err(format!(
                        "{account} learned {learned} in a day, over {}",
                        self.policy.daily_limit
                    ));
                }
            }
        }
        Ok(())
    }
}

type Shared = Arc<Mutex<World>>;
type Effect<T> = Box<dyn FnOnce(&mut World) -> Result<T> + Send>;

/// A request: takes effect at one poll, answers at a later one, may fail
/// before or after its effect.
struct Op<T> {
    world: Shared,
    before: u32,
    after: u32,
    effect: Option<Effect<T>>,
    result: Option<Result<T>>,
    /// Fails after taking effect (the answer is lost).
    lose_answer: bool,
    /// Panics instead of taking effect (a listener that panics).
    panics: bool,
}

impl<T> Unpin for Op<T> {}

/// What a listener of the model panics with; the panic hook keeps it quiet.
const LISTENER_PANIC: &str = "a listener of the model panics";

impl<T: Send + 'static> Future for Op<T> {
    type Output = Result<T>;
    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Result<T>> {
        if self.before > 0 {
            self.before -= 1;
            return Poll::Pending;
        }
        if self.panics {
            self.world
                .lock()
                .unwrap()
                .log("  -> the listener panics".into());
            // The lock is not held: a panic must not poison the world.
            panic!("{LISTENER_PANIC}");
        }
        if let Some(effect) = self.effect.take() {
            let world = self.world.clone();
            let mut world = world.lock().unwrap();
            let result = effect(&mut world);
            self.result = Some(if self.lose_answer && result.is_ok() {
                Err(backend("the answer was lost"))
            } else {
                result
            });
        }
        if self.after > 0 {
            self.after -= 1;
            return Poll::Pending;
        }
        Poll::Ready(
            self.result
                .take()
                .unwrap_or_else(|| Err(backend("polled twice"))),
        )
    }
}

/// A request named `name` from `who`; `fallible` requests may fail.
fn op<T: Send + 'static>(
    world: &Shared,
    who: &str,
    name: &'static str,
    fallible: bool,
    effect: impl FnOnce(&mut World) -> Result<T> + Send + 'static,
) -> Op<T> {
    let mut w = world.lock().unwrap();
    let before = w.rng.below(3) as u32;
    let after = w.rng.below(3) as u32;
    let failures = if fallible { w.failures } else { 0 };
    let fail_before = w.rng.chance(failures);
    let lose_answer = !fail_before && w.rng.chance(failures);
    let who = who.to_owned();
    let effect: Effect<T> = if fail_before {
        Box::new(move |w: &mut World| {
            w.log(format!("{who}: {name} failed before taking effect"));
            Err(backend("failed"))
        })
    } else {
        Box::new(move |w: &mut World| {
            w.log(format!(
                "{who}: {name}{}",
                if lose_answer { " (answer lost)" } else { "" }
            ));
            effect(w)
        })
    };
    Op {
        world: world.clone(),
        before,
        after,
        effect: Some(effect),
        result: None,
        lose_answer,
        panics: false,
    }
}

struct FakeIo {
    world: Shared,
    worker: usize,
}

impl FakeIo {
    fn who(&self) -> String {
        format!("worker {}", self.worker)
    }
}

impl FeedbackIo for FakeIo {
    fn now(&self) -> i64 {
        self.world.lock().unwrap().now
    }

    fn holds_lease(&self) -> BoxFuture<'_, Result<bool>> {
        let me = self.worker;
        Box::pin(op(&self.world, &self.who(), "lease", true, move |w| {
            let held = match w.lease {
                None => true,
                Some(holder) if holder == me => true,
                Some(_) => w.theft && w.rng.chance(20),
            };
            if held && w.lease != Some(me) {
                w.log(format!("worker {me} takes the lease"));
                w.lease = Some(me);
            }
            w.seq += 1;
            if held {
                let seq = w.seq;
                w.lease_ok.insert(me, seq);
            }
            Ok(held)
        }))
    }

    fn open_rows(&self, limit: i64) -> BoxFuture<'_, Result<Vec<SpamFeedbackRecord>>> {
        Box::pin(op(&self.world, &self.who(), "open rows", true, move |w| {
            let rows: Vec<_> = w
                .rows
                .values()
                .filter(|r| r.state == FEEDBACK_PENDING || r.state == FEEDBACK_TRAINED)
                .take(limit as usize)
                .cloned()
                .collect();
            let ids: Vec<&str> = rows.iter().map(|r| r.id.as_str()).collect();
            let line = format!("  -> {ids:?}");
            w.log(line);
            Ok(rows)
        }))
    }

    fn learned_since(&self, account: AccountId, since: i64) -> BoxFuture<'_, Result<u64>> {
        Box::pin(op(
            &self.world,
            &self.who(),
            "learned since",
            true,
            move |w| {
                Ok(w.rows
                    .values()
                    .filter(|r| {
                        r.account == account
                            && (r.state == FEEDBACK_TRAINED || r.state == FEEDBACK_DONE)
                            && r.processed_at.is_some_and(|at| at >= since)
                    })
                    .count() as u64)
            },
        ))
    }

    fn load(&self, account: AccountId, email: EmailId) -> BoxFuture<'_, Result<Option<Loaded>>> {
        Box::pin(op(&self.world, &self.who(), "load", true, move |w| {
            let index = w.account_index(account);
            if email == POISON {
                return Err(backend("this message can never be read"));
            }
            let domain = w.accounts[index].1.clone();
            Ok(w.messages
                .get(&(index, email))
                .cloned()
                .flatten()
                .map(|raw| Loaded {
                    raw,
                    owner: Owner {
                        account: Some(account.to_string()),
                        org: Some("org".into()),
                        domain: Some(domain),
                    },
                }))
        }))
    }

    fn prepare(&self, raw: Arc<Vec<u8>>) -> BoxFuture<'_, Result<Prepared>> {
        Box::pin(op(&self.world, &self.who(), "prepare", false, move |_| {
            let view = MessageView::parse(&raw, &Limits::default());
            let hashes = rp_spam::tokenize::hashes(&view, 12, &KEY);
            Ok(Prepared { view, hashes })
        }))
    }

    fn train(&self, training: BayesTraining) -> BoxFuture<'_, Result<BayesTrainOutcome>> {
        let me = self.worker;
        Box::pin(op(&self.world, &self.who(), "train", true, move |w| {
            // Rule 7: a worker that lost the lease trains at most the row
            // it had checked the lease for.
            w.seq += 1;
            let checked = w.lease_ok.get(&me).copied().unwrap_or(0);
            let trained = w.last_train.get(&me).copied();
            if w.lease != Some(me) && trained.is_some_and(|t| checked < t) {
                let why = format!("worker {me} trained again after losing the lease");
                w.violations.push(why);
            }
            let seq = w.seq;
            w.last_train.insert(me, seq);
            let outcome = w.train(&training);
            let line = format!(
                "  -> {:?} {} {outcome:?}",
                training.feedback, training.label
            );
            w.log(line);
            Ok(outcome)
        }))
    }

    fn set_state<'a>(
        &'a self,
        id: &'a str,
        from: &'a str,
        to: &'a str,
    ) -> BoxFuture<'a, Result<bool>> {
        let (id, from, to) = (id.to_owned(), from.to_owned(), to.to_owned());
        Box::pin(op(&self.world, &self.who(), "set state", true, move |w| {
            let moved = w.rows.get(&id).is_some_and(|r| r.state == from);
            if moved {
                w.set(&id, &to);
            }
            w.log(format!("  -> {id} {from} -> {to}: {moved}"));
            Ok(moved)
        }))
    }

    fn failed<'a>(&'a self, id: &'a str, error: &'a str) -> BoxFuture<'a, Result<()>> {
        let (id, error) = (id.to_owned(), error.to_owned());
        Box::pin(op(&self.world, &self.who(), "failed", true, move |w| {
            let Some(row) = w.rows.get_mut(&id) else {
                return Ok(());
            };
            if row.state != FEEDBACK_PENDING && row.state != FEEDBACK_TRAINED {
                return Ok(());
            }
            row.attempts += 1;
            row.error = Some(error);
            let give_up = row.attempts >= MAX_ATTEMPTS;
            w.log(format!("  -> {id} failed, give up: {give_up}"));
            if give_up {
                w.set(&id, FEEDBACK_FAILED);
            }
            Ok(())
        }))
    }

    fn emit<'a>(
        &'a self,
        row: &'a SpamFeedbackRecord,
        event: &'a Trained<'a>,
    ) -> BoxFuture<'a, Result<()>> {
        let (id, account, email, label) = (
            row.id.clone(),
            row.account,
            row.email,
            event.label.as_str().to_owned(),
        );
        let me = self.worker;
        // Listeners fail, lose their answer and panic like any request.
        let op = op(&self.world, &self.who(), "emit", true, move |w| {
            // Rule 7: a worker that lost the lease tells only what it
            // checked the lease for after learning it.
            let checked = w.lease_ok.get(&me).copied().unwrap_or(0);
            let trained = w.last_train.get(&me).copied().unwrap_or(0);
            if w.lease != Some(me) && checked < trained {
                let why = format!("worker {me} told {id} after losing the lease, unchecked");
                w.violations.push(why);
            }
            w.log(format!("  -> told {id} {label}"));
            w.events.push((id, account, email, label));
            Ok(())
        });
        let mut op = op;
        let mut w = self.world.lock().unwrap();
        let panics = w.panics;
        op.panics = w.rng.chance(panics);
        drop(w);
        Box::pin(op)
    }
}

type Actor = Pin<Box<dyn Future<Output = ()> + Send>>;

fn worker(world: &Shared, index: usize) -> Actor {
    let io = FakeIo {
        world: world.clone(),
        worker: index,
    };
    let policy = world.lock().unwrap().policy;
    Box::pin(async move {
        let metrics = Metrics::default();
        loop {
            let _ = round(&io, policy, &metrics).await;
            // A pause between rounds.
            let _ = op(&io.world, "idle", "sleep", false, |_| Ok(())).await;
        }
    })
}

fn user(world: &Shared, name: &'static str) -> Actor {
    let world = world.clone();
    Box::pin(async move {
        loop {
            let (action, account, email, id) = {
                let mut w = world.lock().unwrap();
                let account = w.rng.below(ACCOUNTS as u64) as usize;
                let email = if account == 0 && w.rng.chance(5) {
                    POISON
                } else {
                    w.rng.below(EMAILS as u64) as i64
                };
                let action = w.rng.below(40);
                // The id is made when the request is, as in Mail::spam_feedback.
                w.next_id += 1;
                (action, account, email, format!("{:08}", w.next_id))
            };
            let result = match action {
                0 => {
                    op(&world, name, "delete", false, move |w| {
                        w.log(format!("  -> account {account} email {email} deleted"));
                        w.messages.insert((account, email), None);
                        Ok(())
                    })
                    .await
                }
                _ => {
                    let label = if action < 20 { "spam" } else { "ham" };
                    let mut queue = op(&world, name, "queue", true, move |w| {
                        let account_id = w.accounts[account].0;
                        let now = w.now;
                        w.log(format!(
                            "  -> {id}: account {account} email {email} {label}"
                        ));
                        w.rows.insert(
                            id.clone(),
                            SpamFeedbackRecord {
                                id: id.clone(),
                                account: account_id,
                                email,
                                label: label.into(),
                                source: "user".into(),
                                mailbox_role: Some(
                                    if label == "ham" { "junk" } else { "inbox" }.into(),
                                ),
                                created_at: now,
                                state: FEEDBACK_PENDING.into(),
                                attempts: 0,
                                error: None,
                                previous: None,
                                processed_at: None,
                            },
                        );
                        w.history
                            .entry(id)
                            .or_default()
                            .push(FEEDBACK_PENDING.into());
                        Ok(())
                    });
                    // A session slow to queue: its row (with the older id)
                    // arrives after newer rows were learned.
                    {
                        let mut w = world.lock().unwrap();
                        if w.rng.chance(30) {
                            queue.before += 5 + w.rng.below(40) as u32;
                        }
                    }
                    queue.await
                }
            };
            let _ = result;
        }
    })
}

fn poll(actor: &mut Actor) {
    let waker = std::task::Waker::noop();
    let mut context = Context::from_waker(waker);
    let _ = actor.as_mut().poll(&mut context);
}

fn fail(world: &Shared, seed: u64, why: &str) -> ! {
    let w = world.lock().unwrap();
    let start = w.trace.len().saturating_sub(300);
    panic!(
        "seed {seed}: {why}\npolicy {:?}, theft {}, failures {}%, panics {}%\ntrace (last {} lines):\n{}",
        w.policy,
        w.theft,
        w.failures,
        w.panics,
        w.trace.len() - start,
        w.trace[start..].join("\n")
    );
}

fn check(world: &Shared, seed: u64) {
    let result = world.lock().unwrap().check();
    if let Err(why) = result {
        fail(world, seed, &why);
    }
}

fn run(seed: u64) {
    let world: Shared = Arc::new(Mutex::new(World::new(seed)));
    let mut workers = vec![worker(&world, 0), worker(&world, 1)];
    let mut users = vec![user(&world, "user a"), user(&world, "user b")];
    for step in 0..STEPS {
        let pick = world.lock().unwrap().rng.below(100);
        match pick {
            0..=39 => poll(&mut workers[0]),
            40..=71 => poll(&mut workers[1]),
            72..=84 => {
                let at = (pick % 2) as usize;
                poll(&mut users[at]);
            }
            85..=87 => {
                let at = (pick % 2) as usize;
                world
                    .lock()
                    .unwrap()
                    .log(format!("step {step}: worker {at} crashes"));
                workers[at] = worker(&world, at);
            }
            88..=91 => {
                let mut w = world.lock().unwrap();
                let jump = w.rng.below(3 * 3600) as i64;
                w.now += jump;
                w.log(format!("step {step}: clock +{jump}s"));
            }
            _ => {
                let at = (pick % 2) as usize;
                poll(&mut workers[at]);
            }
        }
        check(&world, seed);
    }
    // Liveness: users stop, worker 1 stops for good, nothing fails any
    // more and worker 0 gets the lease; every row must end.
    drop(users);
    workers.truncate(1);
    {
        let mut w = world.lock().unwrap();
        w.failures = 0;
        w.panics = 0;
        w.lease = None;
        w.theft = false;
        w.log("liveness: one worker, no failures".into());
    }
    let mut polls = 0;
    loop {
        let open = world
            .lock()
            .unwrap()
            .rows
            .values()
            .any(|r| r.state == FEEDBACK_PENDING || r.state == FEEDBACK_TRAINED);
        if !open {
            break;
        }
        polls += 1;
        if polls > 200_000 {
            fail(
                &world,
                seed,
                "rows are still open after the queue had all the time it needed",
            );
        }
        poll(&mut workers[0]);
        if polls % 50 == 0 {
            check(&world, seed);
        }
    }
    check(&world, seed);
}

fn seeds() -> Vec<u64> {
    if let Some(seed) = std::env::var("RUSTPOST_MODEL_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        return vec![seed];
    }
    let count = std::env::var("RUSTPOST_MODEL_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(100);
    (0..count).collect()
}

/// Keeps the model's own listener panics out of the output; every other
/// panic is reported as usual.
fn quiet_listener_panics() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let ours = info
                .payload()
                .downcast_ref::<String>()
                .is_some_and(|m| m == LISTENER_PANIC);
            if !ours {
                default(info);
            }
        }));
    });
}

#[test]
fn the_feedback_queue_keeps_its_rules_in_any_order() {
    quiet_listener_panics();
    for seed in seeds() {
        run(seed);
    }
}
