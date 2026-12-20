//! The feedback queue's worker (docs/spam-engine.md 8). The decisions are
//! in [`round`], which reaches the world only through [`FeedbackIo`]; the
//! model test drives it with a fake world, the server with [`StoreIo`].
//!
//! Rules of the queue:
//!
//! 1. Every row is processed at least once; learning is idempotent per
//!    message, label and scope, so a crash between any two steps repeats
//!    safely.
//! 2. The last explicit action wins: a row learns only while it is
//!    `pending` and no later row of the same (account, email) exists. The
//!    store checks this in the training's own transaction, under the scope
//!    locks; an older row then becomes `superseded`.
//! 3. A user learns at most `bayes.dailyUserLimit` messages in any 24
//!    hours; more rows are recorded as `limited` and skipped.
//! 4. User feedback trains the user's and the domain's scopes, the global
//!    scope only with `bayes.globalFromFeedback` (docs/spam-engine.md rule
//!    7).
//! 5. A row whose message is gone is `gone`, not an error.
//! 6. The listeners hear of a learned row after the learning committed
//!    (the row is then `trained`), all at once, each within its own time
//!    limit. The row then becomes `done` whatever they answered: a
//!    listener that failed, timed out or panicked is told again later from
//!    a record of its own (row, listener), with a back-off, at most
//!    [`MAX_TELLS`] times, then given up (both counted in the metrics); a
//!    later row of the same email, once done, removes the earlier rows'
//!    records, as what it tells supersedes them (never a later row's).
//!    A listener that failed, first or when told again, is not called
//!    again until its back-off ends: rows meanwhile get a record at once,
//!    and due records wait. So a listener's trouble never holds up Bayes
//!    learning or other rows: every row a round reads is learned (or found
//!    superseded, limited, gone) in that round unless the store or the
//!    blobs failed, and a listener that is down costs at most one time
//!    limit per back-off. A failure to read the message to tell again (or
//!    a panic there) is no fact about the listener: it spends no try and
//!    backs nobody off; the record stalls instead, waits a back-off that
//!    grows from 60 s to an hour, and is given up (counted) after
//!    [`MAX_STALLS`] stalls in a row, about a day. A listener that answers
//!    "not yet" ([`Untaken::NotYet`]: something the event needs is still
//!    on its way, as a delivery record in another node's write buffer)
//!    says something about that row, not about itself: when first told
//!    and when told again, the row's record stalls the same way, no try is
//!    spent, the listener is backed off nowhere, and its other rows are
//!    told as if nothing happened. Only a failure, a time-out or a panic
//!    ([`Untaken::Failed`]) is the listener's own. Stalls count in a row:
//!    once the message is read again they start over, so "stalled" in the
//!    console means unreadable at the last try. Retellings and give-ups are
//!    counted in the store per listener, for the console of any node.
//!    Delivery is at least once (a crash after telling tells again), so
//!    listeners must accept an event twice.
//! 7. Only the node that holds the queue's lease works; it checks the
//!    lease before every row and before telling the listeners, and stops
//!    at once when it lost it.
//! 8. A row that keeps failing is given up (`failed`) after
//!    [`MAX_ATTEMPTS`] tries, so it cannot block the queue; a round stops
//!    learning at its first failure, so an outage costs one row one try
//!    per round, and still tells listeners again (rule 6).
//!    A row with a label that is neither spam nor ham fails at once.
//! 9. A panic in a listener is that listener's failure (rule 6); any
//!    other panic while processing a row is a failed try of that row. It
//!    never leaves the worker, and the row ends `failed` after the limit
//!    instead of panicking every round.
//! 10. Every event carries when its label was given ([`Given`]: the
//!     row's UUIDv7 id as a number, so labels compare exactly as the
//!     queue orders rows, even within one millisecond; kept when told
//!     again), because retelling reorders events: Ana's spam, told again,
//!     can arrive after Cid's ham for the same message. Where a listener
//!     keeps one label per message, the label given last wins whatever
//!     the order of arrival: the corpus (per organization and digest) and
//!     the reputation and campaign reports (per reporter and copy or
//!     campaign) store the 16-byte order key and replace a label only
//!     with one given at the same point or later. Counts of different
//!     reporters are order-independent. Rspamd's own learning is not: it
//!     keeps whatever it was told last, so a late retelling can undo a
//!     newer label there. The Bayes scopes are not listeners: they learn
//!     in the queue's order (rule 2) and are never told again. The ids
//!     come from the clock of the node that ran the move: two moves of
//!     one message on two nodes within their clock skew may be ordered
//!     wrongly, by the queue and the learners alike.

use super::{BLOB_TIMEOUT, Owner, STORE_TIMEOUT, SpamBayes, key_of, timed, unix_now};
use crate::{MailError, Result};
use rp_core::{AccountId, EmailId};
use rp_spam::bayes::Scope;
use rp_spam::engine::BoxFuture;
use rp_spam::metrics::Metrics;
use rp_spam::{Given, Label, MessageView, Source, Trained, Untaken};
use rp_store::StoreError;
use rp_store::spam::{
    BayesScopeOutcome, BayesTrainOutcome, BayesTraining, FEEDBACK_FAILED, FEEDBACK_GONE,
    FEEDBACK_LIMITED, FEEDBACK_PENDING, FEEDBACK_TRAINED, SpamFeedbackRecord, SpamTellDue,
    SpamTellOutcome, SpamTellRetry,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Rows read at a time.
pub(crate) const BATCH: i64 = 100;
/// Rounds of one call of [`SpamBayes::run_feedback`].
const MAX_ROUNDS: usize = 20;
/// Tries before a row is given up (rule 8).
pub(crate) const MAX_ATTEMPTS: i32 = 20;
/// Times a listener is told again before it is given up (rule 6), the
/// first back-off and its ceiling, in seconds, and how many retries a
/// round looks at.
pub(crate) const MAX_TELLS: i32 = 12;
/// Rounds a retelling may find its message unreadable before it is given
/// up, waiting a back-off longer each time (about a day in all).
pub(crate) const MAX_STALLS: i32 = 30;
const TELL_BACKOFF: i64 = 60;
const TELL_BACKOFF_MAX: i64 = 3600;
const TELL_BATCH: i64 = 20;
/// The daily limit's window (rule 3).
pub(crate) const DAY: i64 = 24 * 3600;
/// The queue's lease: how long a node holds it, and how often it renews.
pub(crate) const LEASE_JOB: &str = "spam-feedback";
const LEASE_SECONDS: i64 = 120;
const RENEW_EVERY: Duration = Duration::from_secs(20);

/// What the worker needs of one row's message.
pub(crate) struct Loaded {
    pub raw: Arc<Vec<u8>>,
    pub owner: Owner,
}

/// A parsed message and its token hashes.
pub(crate) struct Prepared {
    pub view: MessageView,
    pub hashes: Vec<u64>,
}

/// The world as the worker sees it.
pub(crate) trait FeedbackIo: Send + Sync {
    fn now(&self) -> i64;
    /// Takes or renews the queue's lease; `false`: another node has it.
    fn holds_lease(&self) -> BoxFuture<'_, Result<bool>>;
    /// The oldest `pending` and `trained` rows, in id order.
    fn open_rows(&self, limit: i64) -> BoxFuture<'_, Result<Vec<SpamFeedbackRecord>>>;
    /// Rows of the account learned since `since`.
    fn learned_since(&self, account: AccountId, since: i64) -> BoxFuture<'_, Result<u64>>;
    /// The message and its owner; `None` if either is gone.
    fn load(&self, account: AccountId, email: EmailId) -> BoxFuture<'_, Result<Option<Loaded>>>;
    /// Parses and tokenises, off the runtime's threads.
    fn prepare(&self, raw: Arc<Vec<u8>>) -> BoxFuture<'_, Result<Prepared>>;
    fn train(&self, training: BayesTraining) -> BoxFuture<'_, Result<BayesTrainOutcome>>;
    /// Moves a row from `from` to `to`; `false` if it was not in `from`.
    fn set_state<'a>(
        &'a self,
        id: &'a str,
        from: &'a str,
        to: &'a str,
    ) -> BoxFuture<'a, Result<bool>>;
    /// Counts a failed try (rule 8).
    fn failed<'a>(&'a self, id: &'a str, error: &'a str) -> BoxFuture<'a, Result<()>>;
    /// The listeners' names.
    fn learners(&self) -> Vec<String>;
    /// Tells the listeners named in `only` about `row`, all at once, each
    /// within its time limit, a panic being that listener's failure
    /// (rules 6, 9). One answer per name; never fails as a whole.
    fn tell<'a>(
        &'a self,
        row: &'a SpamFeedbackRecord,
        event: &'a Trained<'a>,
        only: &'a [String],
    ) -> BoxFuture<'a, Vec<(String, std::result::Result<(), Untaken>)>>;
    /// Ends a `trained` row with the listeners to tell again (see
    /// `BayesStore::finish_spam_feedback`).
    fn finish_row<'a>(
        &'a self,
        id: &'a str,
        retries: Vec<SpamTellRetry>,
    ) -> BoxFuture<'a, Result<bool>>;
    /// Listeners due to be told again.
    fn due_tells(&self, limit: i64) -> BoxFuture<'_, Result<Vec<SpamTellDue>>>;
    /// What became of a listener due to be told again.
    fn settle_tell<'a>(
        &'a self,
        id: &'a str,
        listener: &'a str,
        outcome: SpamTellOutcome,
    ) -> BoxFuture<'a, Result<()>>;
}

/// The listeners that failed lately, kept by a worker across rounds, so a
/// listener that is down is not waited for again until its back-off ends
/// (rule 6).
#[derive(Clone, Debug, Default)]
pub(crate) struct Learners {
    /// Name: (not before, failures in a row).
    down: std::collections::HashMap<String, (i64, u32)>,
}

impl Learners {
    pub fn ready(&self, name: &str, now: i64) -> bool {
        self.down.get(name).is_none_or(|(until, _)| *until <= now)
    }

    /// When a listener that is down may be called again.
    pub fn until(&self, name: &str, now: i64) -> i64 {
        self.down.get(name).map_or(now, |(until, _)| *until)
    }

    /// Records a failure; returns when to try again.
    pub fn failed(&mut self, name: &str, now: i64) -> i64 {
        let entry = self.down.entry(name.to_owned()).or_insert((now, 0));
        let until = now + backoff(entry.1);
        *entry = (until, entry.1 + 1);
        until
    }

    pub fn told(&mut self, name: &str) {
        self.down.remove(name);
    }

    /// Whether a failure left the listener backed off (it was not told
    /// since).
    #[cfg(test)]
    pub fn is_down(&self, name: &str) -> bool {
        self.down.contains_key(name)
    }
}

/// How long to wait after `failures` failures in a row.
pub(crate) fn backoff(failures: u32) -> i64 {
    (TELL_BACKOFF << failures.min(16)).min(TELL_BACKOFF_MAX)
}

/// The settings a round works with.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Policy {
    pub batch: i64,
    pub daily_limit: u64,
    pub global: bool,
}

impl Policy {
    pub fn from_settings(settings: &rp_spam::Settings) -> Self {
        Self {
            batch: BATCH,
            daily_limit: settings.bayes.daily_user_limit,
            global: settings.bayes.global_from_feedback,
        }
    }
}

/// What one round did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeedbackRun {
    /// Rows looked at.
    pub rows: usize,
    /// Rows learned.
    pub trained: usize,
    /// The round read a full batch: there may be more.
    pub more: bool,
    /// The lease was not ours, or was lost.
    pub not_leader: bool,
    /// The round stopped at a row that failed (rule 8).
    pub failed: bool,
    /// Listeners told again (rule 6).
    pub told_again: usize,
}

/// The scopes a user's row trains (rule 4), the user's first.
pub(crate) fn scopes_for(account: AccountId, domain: Option<&str>, global: bool) -> Vec<Scope> {
    let mut scopes = vec![Scope::User(account.to_string())];
    if let Some(domain) = domain {
        scopes.push(Scope::Domain(domain.to_owned()));
    }
    if global {
        scopes.push(Scope::Global);
    }
    scopes
}

/// One pass over a batch of the queue.
pub(crate) async fn round(
    io: &dyn FeedbackIo,
    policy: Policy,
    metrics: &Metrics,
    learners: &mut Learners,
) -> Result<FeedbackRun> {
    let mut run = FeedbackRun::default();
    if !io.holds_lease().await? {
        run.not_leader = true;
        return Ok(run);
    }
    let rows = io.open_rows(policy.batch).await?;
    run.more = rows.len() as i64 >= policy.batch;
    for row in &rows {
        // Rule 7.
        if !io.holds_lease().await? {
            run.not_leader = true;
            return Ok(run);
        }
        run.rows += 1;
        // Rule 9: a row's panic stays with the row.
        let shared = &mut *learners;
        let work: BoxFuture<'_, Result<Step>> = Box::pin(async move {
            match row.state.as_str() {
                FEEDBACK_PENDING => learn(io, policy, metrics, shared, row).await,
                FEEDBACK_TRAINED => tell(io, shared, row).await,
                _ => Ok(Step::Ended),
            }
        });
        let result = match CatchPanic(work).await {
            Ok(result) => result,
            Err(panic) => Err(backend(format!("processing the row panicked: {panic}"))),
        };
        match result {
            Ok(Step::Learned) => run.trained += 1,
            Ok(Step::Ended) => {}
            Ok(Step::LeaseLost) => {
                run.not_leader = true;
                return Ok(run);
            }
            Err(error) => {
                // One failure per round: an outage of the store or the
                // blobs costs the first open row one try, not every row.
                // The listeners are still told again (rule 6): a row that
                // keeps failing does not starve them.
                tracing::warn!(row = %row.id, %error, "spam feedback row failed");
                io.failed(&row.id, &error.to_string()).await?;
                run.failed = true;
                break;
            }
        }
    }
    // Rule 6: listeners told again after the rows, a few at a time.
    match tell_again(io, learners, metrics).await {
        Ok((told, lost)) => {
            run.told_again = told;
            run.not_leader = lost;
        }
        Err(error) => tracing::warn!(%error, "telling learners again failed"),
    }
    Ok(run)
}

/// Tells again the listeners whose record is due (rule 6). Returns how
/// many were told, and whether the lease was lost.
async fn tell_again(
    io: &dyn FeedbackIo,
    learners: &mut Learners,
    metrics: &Metrics,
) -> Result<(usize, bool)> {
    let mut told = 0;
    for due in io.due_tells(TELL_BATCH).await? {
        if !io.holds_lease().await? {
            return Ok((told, true));
        }
        let (id, name) = (due.feedback.id.as_str(), due.listener.as_str());
        let now = io.now();
        if !learners.ready(name, now) {
            // Still backing off: no try spent.
            let again = SpamTellOutcome::Again {
                attempts: due.attempts,
                stalls: due.stalls,
                next_try: learners.until(name, now),
                error: "backing off".to_owned(),
            };
            io.settle_tell(id, name, again).await?;
            continue;
        }
        let shared = &mut *learners;
        let work: BoxFuture<'_, Result<Option<std::result::Result<(), Untaken>>>> =
            Box::pin(retell(io, &due));
        // A listener's own failure (and its panic) comes back as its
        // answer; anything else that went wrong (reading the message, the
        // store, a panic there) is no fact about the listener: no try is
        // spent and it is not backed off, but the record stalls, waiting
        // longer each time, and is given up after MAX_STALLS (rule 6).
        let stalled = match CatchPanic(work).await {
            Ok(Ok(result)) => Ok(result),
            Ok(Err(error)) => Err(error.to_string()),
            Err(panic) => Err(format!("panicked: {panic}")),
        };
        let result = match stalled {
            // "Not yet" is about the row, not the listener (rule 6): it
            // stalls the same way.
            Ok(Some(Err(Untaken::NotYet(why)))) => Err(format!("not yet: {why}")),
            Ok(result) => Ok(result),
            Err(error) => {
                tracing::warn!(row = id, listener = name, %error,
                    "telling a learner again failed before it was asked");
                Err(error)
            }
        };
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                let stalls = due.stalls + 1;
                let outcome = if stalls >= MAX_STALLS {
                    metrics.learner_given_up(name);
                    SpamTellOutcome::GivenUp
                } else {
                    SpamTellOutcome::Again {
                        attempts: due.attempts,
                        stalls,
                        next_try: now + backoff(due.stalls.max(0) as u32),
                        error,
                    }
                };
                io.settle_tell(id, name, outcome).await?;
                continue;
            }
        };
        match result {
            // Nothing left to tell (the message or the label is gone).
            None => io.settle_tell(id, name, SpamTellOutcome::Dropped).await?,
            Some(Ok(())) => {
                shared.told(name);
                told += 1;
                metrics.learner_retold(name);
                io.settle_tell(id, name, SpamTellOutcome::Told).await?;
            }
            // A failure of the listener ("not yet" stalled above).
            Some(Err(error)) => {
                let error = error.to_string();
                let until = shared.failed(name, now);
                let attempts = due.attempts + 1;
                if attempts >= MAX_TELLS {
                    tracing::warn!(row = id, listener = name, %error,
                        "a learner was given up for a feedback row");
                    metrics.learner_given_up(name);
                    io.settle_tell(id, name, SpamTellOutcome::GivenUp).await?;
                } else {
                    // The message was read: whatever stalled it is over
                    // (stalls count in a row).
                    let again = SpamTellOutcome::Again {
                        attempts,
                        stalls: 0,
                        next_try: until,
                        error,
                    };
                    io.settle_tell(id, name, again).await?;
                }
            }
        }
    }
    Ok((told, false))
}

/// Tells one listener about a learned row again; `None` when there is
/// nothing to tell any more.
async fn retell(
    io: &dyn FeedbackIo,
    due: &SpamTellDue,
) -> Result<Option<std::result::Result<(), Untaken>>> {
    let row = &due.feedback;
    let Some(label) = Label::parse(&row.label) else {
        return Ok(None);
    };
    let Some(loaded) = io.load(row.account, row.email).await? else {
        return Ok(None);
    };
    let prepared = io.prepare(loaded.raw.clone()).await?;
    let event = Trained {
        view: &prepared.view,
        raw: &loaded.raw,
        label,
        previous: row.previous.as_deref().and_then(Label::parse),
        source: Source::User,
        account: loaded.owner.account.as_deref(),
        org: loaded.owner.org.as_deref(),
        domain: loaded.owner.domain.as_deref(),
        // Rule 6: a retelling carries the time of the user's action.
        given: Given::of_row(&row.id, row.created_at),
    };
    let only = [due.listener.clone()];
    let answer = io.tell(row, &event, &only).await.pop().map(|(_, r)| r);
    Ok(Some(answer.unwrap_or(Ok(()))))
}

/// A pending row: learn it, then tell the listeners. `true` if learned.
async fn learn(
    io: &dyn FeedbackIo,
    policy: Policy,
    metrics: &Metrics,
    learners: &mut Learners,
    row: &SpamFeedbackRecord,
) -> Result<Step> {
    let Some(label) = Label::parse(&row.label) else {
        io.set_state(&row.id, FEEDBACK_PENDING, FEEDBACK_FAILED)
            .await?;
        return Ok(Step::Ended);
    };
    // Rule 3.
    let since = io.now() - DAY;
    if io.learned_since(row.account, since).await? >= policy.daily_limit {
        io.set_state(&row.id, FEEDBACK_PENDING, FEEDBACK_LIMITED)
            .await?;
        return Ok(Step::Ended);
    }
    // Rule 5.
    let Some(loaded) = io.load(row.account, row.email).await? else {
        io.set_state(&row.id, FEEDBACK_PENDING, FEEDBACK_GONE)
            .await?;
        return Ok(Step::Ended);
    };
    let prepared = io.prepare(loaded.raw.clone()).await?;
    let scopes = scopes_for(row.account, loaded.owner.domain.as_deref(), policy.global);
    // Rule 2 is the store's: this training happens only if the row is
    // still pending and the latest of its email.
    let outcome = io
        .train(BayesTraining {
            scopes: scopes.iter().map(key_of).collect(),
            digest: prepared.view.digest.to_vec(),
            label: label.as_str().to_owned(),
            source: Source::User.as_str().to_owned(),
            hashes: prepared.hashes.clone(),
            now: io.now(),
            feedback: Some(row.id.clone()),
        })
        .await?;
    let BayesTrainOutcome::Trained(outcomes) = outcome else {
        return Ok(Step::Ended);
    };
    let changed = outcomes
        .iter()
        .filter(|o| **o != BayesScopeOutcome::Unchanged)
        .count() as u64;
    metrics.training("bayes", changed);
    let from_junk = row.mailbox_role.as_deref() == Some("junk");
    match label {
        Label::Ham if from_junk => metrics.feedback("fp"),
        Label::Spam if !from_junk => metrics.feedback("fn"),
        _ => {}
    }
    let previous = match outcomes.first() {
        Some(BayesScopeOutcome::Corrected) => Some(label.other()),
        Some(BayesScopeOutcome::Unchanged) => Some(label),
        _ => None,
    };
    match finish(io, learners, row, &loaded, &prepared.view, label, previous).await? {
        Step::Ended => Ok(Step::Learned),
        other => Ok(other),
    }
}

/// A row learned before a crash: tell the listeners now (rule 6).
async fn tell(
    io: &dyn FeedbackIo,
    learners: &mut Learners,
    row: &SpamFeedbackRecord,
) -> Result<Step> {
    let Some(label) = Label::parse(&row.label) else {
        io.finish_row(&row.id, Vec::new()).await?;
        return Ok(Step::Ended);
    };
    let Some(loaded) = io.load(row.account, row.email).await? else {
        // Learned, but nothing left to show the listeners.
        io.finish_row(&row.id, Vec::new()).await?;
        return Ok(Step::Ended);
    };
    let prepared = io.prepare(loaded.raw.clone()).await?;
    let previous = row.previous.as_deref().and_then(Label::parse);
    finish(io, learners, row, &loaded, &prepared.view, label, previous).await
}

/// Tells the listeners, if the lease is still ours, and ends the row
/// whatever they answered (rule 6).
#[allow(clippy::too_many_arguments)]
async fn finish(
    io: &dyn FeedbackIo,
    learners: &mut Learners,
    row: &SpamFeedbackRecord,
    loaded: &Loaded,
    view: &MessageView,
    label: Label,
    previous: Option<Label>,
) -> Result<Step> {
    // Rule 7: a node that lost the lease leaves the row `trained` for the
    // one that has it.
    if !io.holds_lease().await? {
        return Ok(Step::LeaseLost);
    }
    let event = Trained {
        view,
        raw: &loaded.raw,
        label,
        previous,
        source: Source::User,
        account: loaded.owner.account.as_deref(),
        org: loaded.owner.org.as_deref(),
        domain: loaded.owner.domain.as_deref(),
        given: Given::of_row(&row.id, row.created_at),
    };
    let now = io.now();
    let (ready, waiting): (Vec<String>, Vec<String>) = io
        .learners()
        .into_iter()
        .partition(|name| learners.ready(name, now));
    // A listener that is down is not waited for (rule 6).
    let mut retries: Vec<SpamTellRetry> = waiting
        .into_iter()
        .map(|name| SpamTellRetry {
            next_try: learners.until(&name, now),
            listener: name,
            error: "backing off".into(),
            stalled: false,
        })
        .collect();
    for (name, answer) in io.tell(row, &event, &ready).await {
        match answer {
            Ok(()) => learners.told(&name),
            // About this row, not the listener: the record stalls, no try
            // spent, nobody backed off (rule 6).
            Err(Untaken::NotYet(why)) => retries.push(SpamTellRetry {
                next_try: now + backoff(0),
                listener: name,
                error: format!("not yet: {why}"),
                stalled: true,
            }),
            Err(Untaken::Failed(error)) => {
                tracing::warn!(row = %row.id, listener = %name, %error,
                    "a learner failed; it will be told again");
                retries.push(SpamTellRetry {
                    next_try: learners.failed(&name, now),
                    listener: name,
                    error,
                    stalled: false,
                });
            }
        }
    }
    io.finish_row(&row.id, retries).await?;
    Ok(Step::Ended)
}

/// How a row's processing ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// Learned and done (or told and done).
    Learned,
    /// Done with otherwise: limited, gone, superseded, failed.
    Ended,
    /// The lease went before the row was done (rule 7).
    LeaseLost,
}

/// Runs a future and turns a panic in it into an error with its message
/// (rule 9). The future is dropped after a panic, never polled again.
pub(crate) struct CatchPanic<'a, T>(pub BoxFuture<'a, T>);

impl<T> Future for CatchPanic<'_, T> {
    type Output = std::result::Result<T, String>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let inner = &mut self.0;
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            inner.as_mut().poll(context)
        })) {
            Ok(std::task::Poll::Pending) => std::task::Poll::Pending,
            Ok(std::task::Poll::Ready(value)) => std::task::Poll::Ready(Ok(value)),
            Err(panic) => {
                let message = panic
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_owned())
                    .or_else(|| panic.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "a panic".to_owned());
                std::task::Poll::Ready(Err(message))
            }
        }
    }
}

/// The worker's world on a server: the store, the blob store, the
/// listeners and the queue's lease in the database.
pub(crate) struct StoreIo<'a> {
    bayes: &'a SpamBayes,
    /// When the lease was last renewed.
    renewed: Mutex<Option<Instant>>,
}

impl<'a> StoreIo<'a> {
    pub fn new(bayes: &'a SpamBayes) -> Self {
        Self {
            bayes,
            renewed: Mutex::new(None),
        }
    }
}

fn backend(error: impl std::fmt::Display) -> MailError {
    MailError::Store(StoreError::Backend(error.to_string()))
}

impl FeedbackIo for StoreIo<'_> {
    fn now(&self) -> i64 {
        unix_now()
    }

    fn holds_lease(&self) -> BoxFuture<'_, Result<bool>> {
        Box::pin(async move {
            let fresh = self
                .renewed
                .lock()
                .ok()
                .and_then(|r| *r)
                .is_some_and(|at| at.elapsed() < RENEW_EVERY);
            if fresh {
                return Ok(true);
            }
            let started = Instant::now();
            let now = unix_now();
            let store = self.bayes.store().clone();
            let node = self.bayes.node.clone();
            let held = timed(STORE_TIMEOUT, "renewing the feedback lease", async move {
                Ok(store
                    .claim_job(LEASE_JOB, &node, now, now + LEASE_SECONDS)
                    .await?)
            })
            .await?;
            if let Ok(mut renewed) = self.renewed.lock() {
                *renewed = held.then_some(started);
            }
            Ok(held)
        })
    }

    fn open_rows(&self, limit: i64) -> BoxFuture<'_, Result<Vec<SpamFeedbackRecord>>> {
        let store = self.bayes.store().clone();
        Box::pin(timed(
            STORE_TIMEOUT,
            "reading the feedback queue",
            async move { Ok(store.spam().open_spam_feedback(limit).await?) },
        ))
    }

    fn learned_since(&self, account: AccountId, since: i64) -> BoxFuture<'_, Result<u64>> {
        let store = self.bayes.store().clone();
        Box::pin(timed(STORE_TIMEOUT, "counting trainings", async move {
            Ok(store
                .spam()
                .spam_feedback_learned_since(account, since)
                .await?)
        }))
    }

    fn load(&self, account: AccountId, email: EmailId) -> BoxFuture<'_, Result<Option<Loaded>>> {
        Box::pin(async move {
            let Some(owner) = self.bayes.owner(account).await? else {
                return Ok(None);
            };
            let store = self.bayes.store().clone();
            let record = timed(STORE_TIMEOUT, "reading the email", async move {
                Ok(store.email(account, email).await?)
            })
            .await?;
            let Some(record) = record else {
                return Ok(None);
            };
            let org = owner
                .org
                .as_deref()
                .and_then(|o| o.parse().ok())
                .ok_or_else(|| backend("malformed organization id"))?;
            let blobs = self.bayes.mail.blobs.clone();
            let raw =
                match tokio::time::timeout(BLOB_TIMEOUT, blobs.get(org, &record.blob_hash)).await {
                    Ok(Ok(raw)) => raw,
                    Ok(Err(rp_blob::BlobError::NotFound(_))) => return Ok(None),
                    Ok(Err(error)) => return Err(error.into()),
                    Err(_) => return Err(backend("reading the message timed out")),
                };
            Ok(Some(Loaded {
                raw: Arc::new(raw),
                owner,
            }))
        })
    }

    fn prepare(&self, raw: Arc<Vec<u8>>) -> BoxFuture<'_, Result<Prepared>> {
        Box::pin(async move {
            let (view, hashes) = self
                .bayes
                .prepare(vec![raw])
                .await?
                .pop()
                .ok_or_else(|| backend("nothing tokenized"))?;
            Ok(Prepared { view, hashes })
        })
    }

    fn train(&self, training: BayesTraining) -> BoxFuture<'_, Result<BayesTrainOutcome>> {
        Box::pin(self.bayes.train(training))
    }

    fn set_state<'b>(
        &'b self,
        id: &'b str,
        from: &'b str,
        to: &'b str,
    ) -> BoxFuture<'b, Result<bool>> {
        let store = self.bayes.store().clone();
        Box::pin(timed(
            STORE_TIMEOUT,
            "updating the feedback queue",
            async move {
                Ok(store
                    .spam()
                    .set_spam_feedback_state(id, from, to, None, unix_now())
                    .await?)
            },
        ))
    }

    fn failed<'b>(&'b self, id: &'b str, error: &'b str) -> BoxFuture<'b, Result<()>> {
        let store = self.bayes.store().clone();
        Box::pin(timed(
            STORE_TIMEOUT,
            "updating the feedback queue",
            async move {
                store
                    .spam()
                    .spam_feedback_failed(id, error, MAX_ATTEMPTS, unix_now())
                    .await?;
                Ok(())
            },
        ))
    }

    fn learners(&self) -> Vec<String> {
        self.bayes
            .listeners
            .iter()
            .map(|l| l.name().to_owned())
            .collect()
    }

    fn tell<'b>(
        &'b self,
        _row: &'b SpamFeedbackRecord,
        event: &'b Trained<'b>,
        only: &'b [String],
    ) -> BoxFuture<'b, Vec<(String, std::result::Result<(), Untaken>)>> {
        Box::pin(async move {
            let calls = self
                .bayes
                .listeners
                .iter()
                .filter(|l| only.iter().any(|name| name == l.name()))
                .map(|listener| async move {
                    let call: BoxFuture<'_, std::result::Result<(), Untaken>> =
                        Box::pin(async move {
                            match tokio::time::timeout(
                                self.bayes.listener_timeout,
                                listener.trained(event),
                            )
                            .await
                            {
                                Ok(answer) => answer,
                                Err(_) => Err(Untaken::Failed("timed out".to_owned())),
                            }
                        });
                    let answer = match CatchPanic(call).await {
                        Ok(answer) => answer,
                        Err(panic) => Err(Untaken::Failed(format!("panicked: {panic}"))),
                    };
                    (listener.name().to_owned(), answer)
                })
                .collect();
            rp_spam::engine::join_all(calls).await
        })
    }

    fn finish_row<'b>(
        &'b self,
        id: &'b str,
        retries: Vec<SpamTellRetry>,
    ) -> BoxFuture<'b, Result<bool>> {
        let store = self.bayes.store().clone();
        Box::pin(timed(STORE_TIMEOUT, "ending a feedback row", async move {
            Ok(store
                .spam()
                .finish_spam_feedback(id, retries, unix_now())
                .await?)
        }))
    }

    fn due_tells(&self, limit: i64) -> BoxFuture<'_, Result<Vec<SpamTellDue>>> {
        let store = self.bayes.store().clone();
        Box::pin(timed(
            STORE_TIMEOUT,
            "reading learners to tell",
            async move { Ok(store.spam().due_spam_tells(unix_now(), limit).await?) },
        ))
    }

    fn settle_tell<'b>(
        &'b self,
        id: &'b str,
        listener: &'b str,
        outcome: SpamTellOutcome,
    ) -> BoxFuture<'b, Result<()>> {
        let store = self.bayes.store().clone();
        Box::pin(timed(STORE_TIMEOUT, "recording a learner", async move {
            Ok(store.spam().settle_spam_tell(id, listener, outcome).await?)
        }))
    }
}

impl SpamBayes {
    /// Works the feedback queue until it is empty, for at most a few
    /// batches. Safe on every node: only the lease holder works.
    pub async fn run_feedback(&self) -> Result<FeedbackRun> {
        let io = StoreIo::new(self);
        let mut total = FeedbackRun::default();
        // The listeners' back-offs live across calls (rule 6).
        let mut learners = self.learners.lock().map(|l| l.clone()).unwrap_or_default();
        let mut result = Ok(());
        for _ in 0..MAX_ROUNDS {
            let policy = Policy::from_settings(&self.engine.settings().0);
            let run = match round(&io, policy, self.engine.metrics(), &mut learners).await {
                Ok(run) => run,
                Err(error) => {
                    result = Err(error);
                    break;
                }
            };
            total.rows += run.rows;
            total.trained += run.trained;
            total.told_again += run.told_again;
            total.not_leader = run.not_leader;
            total.failed |= run.failed;
            if !run.more || run.not_leader || run.failed {
                break;
            }
        }
        if let Ok(mut kept) = self.learners.lock() {
            *kept = learners;
        }
        result.map(|()| total)
    }
}
