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
//! panic like any request, and so does reading a message. The store's training applies rule 2 of the
//! queue exactly as the SQL does (pending, and no later row).
//!
//! The learner also goes down for hours at a time: rows behind it must
//! still be learned in the round that reads them (queue rule 6). It keeps
//! one label per (organization, digest) as the corpus does, by when the
//! label was given: when nothing is left to tell, it must hold the label
//! of the organization's latest action on that message, whichever
//! account gave it (rule 10). Each user move takes a second, so no two
//! labels tie.
//!
//! A second listener, the waiter, answers "not yet" for some rows until
//! their record appears (as reputation does before a delivery record is
//! written): that must stall the row's record, spend no try, back the
//! waiter off nowhere (its other rows are told on time), and the row must
//! be told once its record is there.
//!
//! Every rule is checked after every step. On a failure the test prints
//! the seed and the trace; `RUSTPOST_MODEL_SEED=<n>` replays one seed and
//! `RUSTPOST_MODEL_SEEDS=<n>` sets how many run.

use super::feedback::{
    CatchPanic, DAY, FeedbackIo, Learners, Loaded, MAX_ATTEMPTS, MAX_STALLS, MAX_TELLS, Policy,
    Prepared, round,
};
use super::{Owner, key_of};
use crate::{MailError, Result};
use rp_core::{AccountId, EmailId};
use rp_spam::bayes::Scope;
use rp_spam::engine::BoxFuture;
use rp_spam::metrics::Metrics;
use rp_spam::settings::Limits;
use rp_spam::{MessageView, Trained, Untaken};
use rp_store::StoreError;
use rp_store::spam::{
    BayesScopeKey, BayesScopeOutcome, BayesTrainOutcome, BayesTraining, FEEDBACK_DONE,
    FEEDBACK_FAILED, FEEDBACK_GONE, FEEDBACK_LIMITED, FEEDBACK_PENDING, FEEDBACK_SUPERSEDED,
    FEEDBACK_TRAINED, SpamFeedbackRecord, SpamTellDue, SpamTellOutcome, SpamTellRetry,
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
    /// Listeners to tell again: (row, listener) -> (attempts, next try).
    tells: BTreeMap<(String, String), (i32, i32, i64)>,
    /// The learner fails every call until then (it is down).
    learner_down_until: i64,
    /// Rows whose learner was given up, or whose telling a later row
    /// superseded.
    gave_up: BTreeSet<String>,
    superseded_tells: BTreeSet<String>,
    /// The ids each worker read in its current round.
    reads: HashMap<usize, Vec<String>>,
    /// What the learner keeps per (organization, digest): every account
    /// is in one organization here. Label and when it was given.
    corpus: HashMap<Vec<u8>, (String, u128)>,
    /// Reading any message panics (a direct test sets it).
    load_panics: bool,
    /// When the waiter can take each row (its record appears); absent:
    /// at once.
    ready_at: HashMap<String, i64>,
    /// Rows the waiter took.
    waiter_told: BTreeSet<String>,
    /// The waiter's last answer per row, as the worker got it.
    waiter_answer: HashMap<String, Heard>,
    /// Rows the waiter answered "not yet" for.
    waiter_not_yet: BTreeSet<String>,
    /// Per worker: the waiter failed (not "not yet") since it last took
    /// a row, so the worker may back it off.
    waiter_failed: HashMap<usize, bool>,
    /// Rows whose waiter record was given up while its last answer was
    /// "not yet".
    waiter_gave_up_not_yet: BTreeSet<String>,
}

/// What a listener answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Heard {
    Took,
    NotYet,
    Failed,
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
            tells: BTreeMap::new(),
            learner_down_until: 0,
            gave_up: BTreeSet::new(),
            superseded_tells: BTreeSet::new(),
            reads: HashMap::new(),
            corpus: HashMap::new(),
            load_panics: false,
            ready_at: HashMap::new(),
            waiter_told: BTreeSet::new(),
            waiter_answer: HashMap::new(),
            waiter_not_yet: BTreeSet::new(),
            waiter_failed: HashMap::new(),
            waiter_gave_up_not_yet: BTreeSet::new(),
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
                    // The case, not the account's id.
                    let index = self.account_index(*account);
                    return Err(format!(
                        "account #{index} ({source}) trained a {} scope not its own",
                        scope.kind
                    ));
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
        // A learner is told again a bounded number of times (rule 6).
        if let Some(((id, _), (attempts, stalls, _))) = self
            .tells
            .iter()
            .find(|(_, (a, s, _))| *a >= MAX_TELLS || *s >= MAX_STALLS)
        {
            return Err(format!(
                "{id} was tried {attempts} times and stalled {stalls}, over {MAX_TELLS}/{MAX_STALLS}"
            ));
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
                            "account #{account_index} email {email}: latest row {} says {}, the user scope holds {learned:?}",
                            latest.id, latest.label
                        ));
                    }
                }
                // The listeners heard of every learned row (rule 6).
                let exists = matches!(self.messages.get(&(account_index, email)), Some(Some(_)));
                for row in rows {
                    let accounted = told.contains(row.id.as_str())
                        || self.tells.keys().any(|(r, _)| *r == row.id)
                        || self.gave_up.contains(&row.id)
                        || self.superseded_tells.contains(&row.id);
                    if row.state == FEEDBACK_DONE
                        && self.ever_trained.contains(&row.id)
                        && exists
                        && !accounted
                    {
                        return Err(format!(
                            "row {} is done, was never told and nothing is left to tell it",
                            row.id
                        ));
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
                let telling = rows
                    .iter()
                    .any(|r| self.tells.keys().any(|(t, _)| *t == r.id));
                if strict
                    && exists
                    && !open
                    && !telling
                    && let Some(row) = learned_last
                    && row.state == FEEDBACK_DONE
                    && !self.gave_up.contains(&row.id)
                {
                    let heard = heard_last.get(&(*account, email)).copied();
                    if heard != Some(row.label.as_str()) {
                        return Err(format!(
                            "account #{account_index} email {email}: learned {} last, listeners last heard {heard:?}",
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
                        "account #{account_index} learned {learned} in a day, over {}",
                        self.policy.daily_limit
                    ));
                }
            }
        }
        // Within an organization the last label given wins, however the
        // learner heard them: per (organization, digest), once nothing is
        // left to tell, the learner holds the label of the latest learned
        // row of that message, whichever account gave it (rule 6).
        if strict {
            let mut groups: HashMap<&Vec<u8>, Vec<&SpamFeedbackRecord>> = HashMap::new();
            for row in self.rows.values() {
                let index = self.account_index(row.account);
                if let Some(digest) = self.digests.get(&(index, row.email)) {
                    groups.entry(digest).or_default().push(row);
                }
            }
            for (digest, rows) in groups {
                let open = rows
                    .iter()
                    .any(|r| r.state == FEEDBACK_PENDING || r.state == FEEDBACK_TRAINED);
                let telling = rows
                    .iter()
                    .any(|r| self.tells.keys().any(|(t, _)| *t == r.id));
                let latest = rows
                    .iter()
                    .filter(|r| self.ever_trained.contains(&r.id))
                    .max_by_key(|r| (r.created_at, r.id.clone()));
                let Some(latest) = latest else {
                    continue;
                };
                let index = self.account_index(latest.account);
                let exists = matches!(self.messages.get(&(index, latest.email)), Some(Some(_)));
                if open
                    || telling
                    || !exists
                    || latest.state != FEEDBACK_DONE
                    || self.gave_up.contains(&latest.id)
                {
                    continue;
                }
                let kept = self.corpus.get(digest).map(|(label, _)| label.as_str());
                if kept != Some(latest.label.as_str()) {
                    return Err(format!(
                        "the organization's last label for a message is {} (row {}), the learner keeps {kept:?}",
                        latest.label, latest.id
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

impl FakeIo {
    /// The learner: fails, loses its answer and panics like any request,
    /// and is down for hours at a time.
    fn tell_learner<'a>(
        &'a self,
        row: &'a SpamFeedbackRecord,
        event: &'a Trained<'a>,
    ) -> BoxFuture<'a, std::result::Result<(), Untaken>> {
        let (id, account, email, label) = (
            row.id.clone(),
            row.account,
            row.email,
            event.label.as_str().to_owned(),
        );
        let (digest, given_at) = (event.view.digest.to_vec(), event.given.order);
        let me = self.worker;
        let mut call = op(&self.world, &self.who(), "tell", true, move |w| {
            // Rule 7: a worker that lost the lease tells only what it
            // checked the lease for after learning it.
            let checked = w.lease_ok.get(&me).copied().unwrap_or(0);
            let trained = w.last_train.get(&me).copied().unwrap_or(0);
            if w.lease != Some(me) && checked < trained {
                let why = format!("worker {me} told {id} after losing the lease, unchecked");
                w.violations.push(why);
            }
            if w.now < w.learner_down_until {
                w.log(format!("  -> the learner is down: {id} not told"));
                return Err(backend("the learner is down"));
            }
            w.log(format!("  -> told {id} {label} given at {given_at}"));
            // As the corpus keeps it: one label per (organization, digest),
            // replaced only by one given at the same time or later.
            let keep = w.corpus.get(&digest).is_none_or(|(_, at)| *at <= given_at);
            if keep {
                w.corpus.insert(digest, (label.clone(), given_at));
            }
            w.events.push((id, account, email, label));
            Ok(())
        });
        {
            let mut w = self.world.lock().unwrap();
            let panics = w.panics;
            call.panics = w.rng.chance(panics);
        }
        Box::pin(async move {
            // As the real `tell`: a learner's panic is its failure.
            match CatchPanic(Box::pin(call)).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(Untaken::Failed(error.to_string())),
                Err(panic) => Err(Untaken::Failed(format!("panicked: {panic}"))),
            }
        })
    }

    /// The waiter: answers "not yet" until the row's record appears, and
    /// fails and loses its answer like any request.
    fn tell_waiter<'a>(
        &'a self,
        row: &'a SpamFeedbackRecord,
    ) -> BoxFuture<'a, std::result::Result<(), Untaken>> {
        let id = row.id.clone();
        let call = op(&self.world, &self.who(), "tell waiter", true, {
            let id = id.clone();
            move |w| {
                let ready = w.ready_at.get(&id).copied().unwrap_or(0);
                if w.now < ready {
                    w.log(format!("  -> the waiter: {id} not yet (until {ready})"));
                    return Ok(false);
                }
                w.log(format!("  -> the waiter took {id}"));
                w.waiter_told.insert(id);
                Ok(true)
            }
        });
        let world = self.world.clone();
        let me = self.worker;
        Box::pin(async move {
            let (answer, heard) = match call.await {
                Ok(true) => (Ok(()), Heard::Took),
                Ok(false) => (Err(Untaken::NotYet("no record".into())), Heard::NotYet),
                Err(error) => (Err(Untaken::Failed(error.to_string())), Heard::Failed),
            };
            let mut w = world.lock().unwrap();
            w.waiter_answer.insert(id.clone(), heard);
            match heard {
                Heard::Took => {
                    w.waiter_failed.insert(me, false);
                }
                Heard::Failed => {
                    w.waiter_failed.insert(me, true);
                }
                Heard::NotYet => {
                    w.waiter_not_yet.insert(id);
                }
            }
            answer
        })
    }
}

/// Queue rule 6: a worker backs the waiter off only after it failed, never
/// for "not yet".
fn check_backing_off(w: &mut World, worker: usize, listener: &str, error: &str) {
    if listener == WAITER
        && error == "backing off"
        && !w.waiter_failed.get(&worker).copied().unwrap_or(false)
    {
        let why = format!("worker {worker} backs the waiter off, but it only answered \"not yet\"");
        w.violations.push(why);
    }
}

/// Queue rule 6: "not yet" spends no try. `attempts` is what the record
/// holds after the answer, `before` what it held before (none: a first
/// tell).
fn check_no_try_spent(w: &mut World, id: &str, listener: &str, before: Option<i32>, attempts: i32) {
    if listener == WAITER && w.waiter_answer.get(id) == Some(&Heard::NotYet) {
        let spent = attempts > before.unwrap_or(0);
        if spent {
            let why = format!("\"not yet\" for {id} spent a try ({before:?} -> {attempts})");
            w.violations.push(why);
        }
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
                Some(_) => w.theft && w.rng.chance(40),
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
        let me = self.worker;
        Box::pin(op(&self.world, &self.who(), "open rows", true, move |w| {
            let rows: Vec<_> = w
                .rows
                .values()
                .filter(|r| r.state == FEEDBACK_PENDING || r.state == FEEDBACK_TRAINED)
                .take(limit as usize)
                .cloned()
                .collect();
            let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
            w.log(format!("  -> {ids:?}"));
            w.reads.insert(me, ids);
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
        let mut load = op(&self.world, &self.who(), "load", true, move |w| {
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
        });
        // Any code may panic, not only a learner (queue rule 9).
        {
            let mut w = self.world.lock().unwrap();
            let panics = w.panics;
            load.panics = w.load_panics || w.rng.chance(panics);
        }
        Box::pin(load)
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

    fn learners(&self) -> Vec<String> {
        vec![LEARNER.to_owned(), WAITER.to_owned()]
    }

    fn tell<'a>(
        &'a self,
        row: &'a SpamFeedbackRecord,
        event: &'a Trained<'a>,
        only: &'a [String],
    ) -> BoxFuture<'a, Vec<(String, std::result::Result<(), Untaken>)>> {
        let learner = only
            .iter()
            .any(|name| name == LEARNER)
            .then(|| self.tell_learner(row, event));
        let waiter = only
            .iter()
            .any(|name| name == WAITER)
            .then(|| self.tell_waiter(row));
        Box::pin(async move {
            let mut answers = Vec::new();
            if let Some(call) = learner {
                answers.push((LEARNER.to_owned(), call.await));
            }
            if let Some(call) = waiter {
                answers.push((WAITER.to_owned(), call.await));
            }
            answers
        })
    }

    fn finish_row<'a>(
        &'a self,
        id: &'a str,
        retries: Vec<SpamTellRetry>,
    ) -> BoxFuture<'a, Result<bool>> {
        let id = id.to_owned();
        let me = self.worker;
        Box::pin(op(&self.world, &self.who(), "finish row", true, move |w| {
            // As `finish_spam_feedback` does it, in one transaction.
            let Some(row) = w.rows.get(&id).cloned() else {
                return Ok(false);
            };
            if row.state != FEEDBACK_TRAINED {
                w.log(format!("  -> {id} not trained: not finished"));
                return Ok(false);
            }
            w.set(&id, FEEDBACK_DONE);
            let earlier: Vec<String> = w
                .rows
                .values()
                .filter(|r| r.account == row.account && r.email == row.email && r.id < id)
                .map(|r| r.id.clone())
                .collect();
            for earlier in earlier {
                let gone: Vec<(String, String)> = w
                    .tells
                    .keys()
                    .filter(|(r, _)| *r == earlier)
                    .cloned()
                    .collect();
                for key in gone {
                    w.tells.remove(&key);
                    w.superseded_tells.insert(key.0);
                }
            }
            // Finished once: the row has no records yet.
            for retry in retries {
                check_backing_off(w, me, &retry.listener, &retry.error);
                // A listener that answered "not yet" spent no try: one
                // stall (as `finish_spam_feedback` stores it).
                let record = if retry.stalled {
                    (0, 1, retry.next_try)
                } else {
                    (1, 0, retry.next_try)
                };
                check_no_try_spent(w, &id, &retry.listener, None, record.0);
                w.tells.insert((id.clone(), retry.listener), record);
            }
            w.log(format!("  -> {id} done"));
            Ok(true)
        }))
    }

    fn due_tells(&self, limit: i64) -> BoxFuture<'_, Result<Vec<SpamTellDue>>> {
        Box::pin(op(&self.world, &self.who(), "due tells", true, move |w| {
            let mut due: Vec<SpamTellDue> = w
                .tells
                .iter()
                .filter(|(_, (_, _, next))| *next <= w.now)
                .filter_map(|((id, listener), (attempts, stalls, next))| {
                    Some(SpamTellDue {
                        feedback: w.rows.get(id)?.clone(),
                        listener: listener.clone(),
                        attempts: *attempts,
                        stalls: *stalls,
                        next_try: *next,
                    })
                })
                .collect();
            due.sort_by(|a, b| (a.next_try, &a.feedback.id).cmp(&(b.next_try, &b.feedback.id)));
            due.truncate(limit as usize);
            Ok(due)
        }))
    }

    fn settle_tell<'a>(
        &'a self,
        id: &'a str,
        listener: &'a str,
        outcome: SpamTellOutcome,
    ) -> BoxFuture<'a, Result<()>> {
        let key = (id.to_owned(), listener.to_owned());
        let me = self.worker;
        Box::pin(op(
            &self.world,
            &self.who(),
            "settle tell",
            true,
            move |w| {
                match outcome {
                    SpamTellOutcome::Again {
                        attempts,
                        stalls,
                        next_try,
                        error,
                    } => {
                        check_backing_off(w, me, &key.1, &error);
                        if let Some(before) = w.tells.get(&key).map(|e| e.0) {
                            check_no_try_spent(w, &key.0, &key.1, Some(before), attempts);
                        }
                        if let Some(entry) = w.tells.get_mut(&key) {
                            *entry = (attempts, stalls, next_try);
                        }
                        w.log(format!(
                            "  -> {} again at {next_try}, try {attempts}, stall {stalls}",
                            key.0
                        ));
                    }
                    outcome => {
                        if w.tells.remove(&key).is_some() {
                            let told = if key.1 == WAITER {
                                w.waiter_told.contains(&key.0)
                            } else {
                                w.events.iter().any(|e| e.0 == key.0)
                            };
                            if !told {
                                w.gave_up.insert(key.0.clone());
                            }
                            if key.1 == WAITER
                                && matches!(outcome, SpamTellOutcome::GivenUp)
                                && w.waiter_answer.get(&key.0) == Some(&Heard::NotYet)
                            {
                                w.waiter_gave_up_not_yet.insert(key.0.clone());
                            }
                            w.log(format!("  -> {} settled {outcome:?} (told: {told})", key.0));
                        }
                    }
                }
                Ok(())
            },
        ))
    }
}

/// The model's learner, and the listener that answers "not yet".
const LEARNER: &str = "learner";
const WAITER: &str = "waiter";

type Actor = Pin<Box<dyn Future<Output = ()> + Send>>;

fn worker(world: &Shared, index: usize) -> Actor {
    let io = FakeIo {
        world: world.clone(),
        worker: index,
    };
    let policy = world.lock().unwrap().policy;
    Box::pin(async move {
        let metrics = Metrics::default();
        // Back-offs live in the worker, and go with it when it crashes.
        let mut learners = Learners::default();
        loop {
            let run = round(&io, policy, &metrics, &mut learners).await;
            // Rule 6: only the waiter's own failures back it off, never
            // "not yet".
            {
                let mut w = io.world.lock().unwrap();
                let failed = w.waiter_failed.get(&index).copied().unwrap_or(false);
                if learners.is_down(WAITER) && !failed {
                    let why = format!(
                        "worker {index} has the waiter backed off, but it only answered \"not yet\""
                    );
                    w.violations.push(why);
                }
            }
            // Rule 6: a learner's trouble never holds a row up. A round
            // that kept its lease and met no failure of the store leaves
            // none of the rows it read open (one worker at a time).
            if let Ok(run) = run
                && !run.not_leader
                && !run.failed
            {
                let mut w = io.world.lock().unwrap();
                let read = w.reads.remove(&index).unwrap_or_default();
                if !w.shared {
                    let open: Vec<String> = read
                        .into_iter()
                        .filter(|id| {
                            w.rows.get(id).is_some_and(|r| {
                                r.state == FEEDBACK_PENDING || r.state == FEEDBACK_TRAINED
                            })
                        })
                        .collect();
                    if !open.is_empty() {
                        let why = format!("worker {index} ended a round with {open:?} still open");
                        w.violations.push(why);
                    }
                }
            }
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
                        // A second a move: labels given at one time do
                        // not tie.
                        w.now += 1;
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
                        // Half the rows' records reach the waiter only
                        // later (a delivery buffer), some long enough to
                        // meet a retelling, all well within the stalls a
                        // record may take (about a day).
                        if w.rng.chance(50) {
                            let ready = now + w.rng.below(6 * 3600) as i64;
                            w.ready_at.insert(id.clone(), ready);
                        }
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
                // Now and then the learner goes down for hours.
                if w.rng.chance(15) {
                    let until = w.now + 3600 * (1 + w.rng.below(30) as i64);
                    w.learner_down_until = until;
                    w.log(format!("step {step}: the learner is down until {until}"));
                }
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
        w.learner_down_until = 0;
        w.lease = None;
        w.theft = false;
        w.log("liveness: one worker, no failures".into());
    }
    let mut polls = 0;
    loop {
        let open = {
            let w = world.lock().unwrap();
            w.rows
                .values()
                .any(|r| r.state == FEEDBACK_PENDING || r.state == FEEDBACK_TRAINED)
                || !w.tells.is_empty()
        };
        if !open {
            break;
        }
        polls += 1;
        // Time passes, so the learners' back-offs end.
        if polls % 100 == 0 {
            world.lock().unwrap().now += 600;
        }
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
    // Rule 6: a row the waiter answered "not yet" for is told once its
    // record is there, unless the message went, a later row superseded
    // it, or the waiter failed it out (its own failures, not "not yet").
    let w = world.lock().unwrap();
    if let Some(id) = w.waiter_gave_up_not_yet.iter().next().cloned() {
        drop(w);
        fail(
            &world,
            seed,
            &format!("the waiter was given up on {id} while it said \"not yet\""),
        );
    }
    let untold: Vec<String> = w
        .waiter_not_yet
        .iter()
        .filter(|id| !w.waiter_told.contains(*id))
        .filter(|id| !w.superseded_tells.contains(*id) && !w.gave_up.contains(*id))
        .filter(|id| {
            w.rows.get(*id).is_some_and(|row| {
                let index = w.account_index(row.account);
                row.email != POISON && matches!(w.messages.get(&(index, row.email)), Some(Some(_)))
            })
        })
        .cloned()
        .collect();
    drop(w);
    if !untold.is_empty() {
        fail(
            &world,
            seed,
            &format!("rows the waiter said \"not yet\" for were never told: {untold:?}"),
        );
    }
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

/// A panic while preparing a retelling, before the learner is asked, is no
/// fact about the learner: it spends no try and backs it off nowhere; the
/// record stalls and waits (queue rule 6).
#[test]
fn a_panic_before_the_learner_is_asked_spends_no_try() {
    quiet_listener_panics();
    let world: Shared = Arc::new(Mutex::new(World::new(2)));
    let (policy, now) = {
        let mut w = world.lock().unwrap();
        w.failures = 0;
        w.panics = 0;
        w.load_panics = true;
        let account = w.accounts[0].0;
        let id = "00000001".to_owned();
        let row = SpamFeedbackRecord {
            id: id.clone(),
            account,
            email: 1,
            label: "spam".into(),
            source: "user".into(),
            mailbox_role: None,
            created_at: w.now,
            state: FEEDBACK_DONE.into(),
            attempts: 0,
            error: None,
            previous: None,
            processed_at: Some(w.now),
        };
        w.rows.insert(id.clone(), row);
        w.tells.insert((id, LEARNER.to_owned()), (1, 0, 0));
        (w.policy, w.now)
    };
    let io = FakeIo {
        world: world.clone(),
        worker: 0,
    };
    let metrics = Metrics::default();
    let mut learners = Learners::default();
    let mut round: Pin<Box<dyn Future<Output = Result<super::FeedbackRun>> + Send + '_>> =
        Box::pin(round(&io, policy, &metrics, &mut learners));
    let waker = std::task::Waker::noop();
    let mut context = Context::from_waker(waker);
    let run = loop {
        if let Poll::Ready(run) = round.as_mut().poll(&mut context) {
            break run;
        }
    };
    drop(round);
    assert_eq!(run.unwrap().told_again, 0);
    let w = world.lock().unwrap();
    let (attempts, stalls, next) = w.tells[&("00000001".to_owned(), LEARNER.to_owned())];
    assert_eq!((attempts, stalls), (1, 1), "no try spent, one stall");
    assert!(next > now, "it waits");
    assert!(
        learners.ready(LEARNER, now),
        "the learner is not backed off"
    );
}

/// Runs one round of worker 0 to its end.
fn one_round(world: &Shared, learners: &mut Learners) -> super::FeedbackRun {
    let policy = world.lock().unwrap().policy;
    let io = FakeIo {
        world: world.clone(),
        worker: 0,
    };
    let metrics = Metrics::default();
    let mut round: Pin<Box<dyn Future<Output = Result<super::FeedbackRun>> + Send + '_>> =
        Box::pin(round(&io, policy, &metrics, learners));
    let waker = std::task::Waker::noop();
    let mut context = Context::from_waker(waker);
    loop {
        if let Poll::Ready(run) = round.as_mut().poll(&mut context) {
            return run.unwrap();
        }
    }
}

/// Queue rule 6: a listener that answers "not yet" says something about
/// the row: when first told and when told again, its record stalls, no
/// try is spent, the listener is backed off nowhere, and the row is told
/// once it can be.
#[test]
fn not_yet_stalls_the_row_and_backs_nobody_off() {
    quiet_listener_panics();
    let world: Shared = Arc::new(Mutex::new(World::new(4)));
    let id = "00000001".to_owned();
    let start = {
        let mut w = world.lock().unwrap();
        w.failures = 0;
        w.panics = 0;
        w.policy.daily_limit = 10;
        let account = w.accounts[1].0;
        let now = w.now;
        w.rows.insert(
            id.clone(),
            SpamFeedbackRecord {
                id: id.clone(),
                account,
                email: 1,
                label: "spam".into(),
                source: "user".into(),
                mailbox_role: None,
                created_at: now,
                state: FEEDBACK_PENDING.into(),
                attempts: 0,
                error: None,
                previous: None,
                processed_at: None,
            },
        );
        w.history
            .entry(id.clone())
            .or_default()
            .push(FEEDBACK_PENDING.into());
        w.ready_at.insert(id.clone(), now + 1000);
        now
    };
    let mut learners = Learners::default();
    let key = (id.clone(), WAITER.to_owned());
    // Learned and told: the waiter says "not yet".
    one_round(&world, &mut learners);
    {
        let w = world.lock().unwrap();
        let (attempts, stalls, next) = w.tells[&key];
        assert_eq!((attempts, stalls), (0, 1), "no try spent, one stall");
        assert!(next > start, "it waits");
        assert!(!w.tells.contains_key(&(id.clone(), LEARNER.to_owned())));
    }
    assert!(!learners.is_down(WAITER), "the waiter is not backed off");
    // Told again before its record: "not yet" again.
    world.lock().unwrap().now = start + 100;
    one_round(&world, &mut learners);
    {
        let w = world.lock().unwrap();
        assert_eq!(w.tells[&key].0, 0, "no try spent");
        assert_eq!(w.tells[&key].1, 2, "a second stall");
    }
    assert!(!learners.is_down(WAITER), "the waiter is not backed off");
    // Once the record is there, it is told.
    world.lock().unwrap().now = start + 2000;
    one_round(&world, &mut learners);
    let w = world.lock().unwrap();
    assert!(w.waiter_told.contains(&id));
    assert!(!w.tells.contains_key(&key));
}
