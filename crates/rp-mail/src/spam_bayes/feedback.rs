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
//!    (the row is then `trained`) and before the row is `done`; a row left
//!    `trained` by a crash, or by a listener that failed or timed out, is
//!    told again (to every listener) in a later round: delivery is at
//!    least once, so listeners must accept an event twice. A row becomes
//!    `done` only once every listener took it.
//! 7. Only the node that holds the queue's lease works; it checks the
//!    lease before every row and before telling the listeners, and stops
//!    at once when it lost it.
//! 8. A row that keeps failing is given up (`failed`) after
//!    [`MAX_ATTEMPTS`] tries, so it cannot block the queue; a round stops
//!    at its first failure, so an outage costs one row one try per round.
//!    A row with a label that is neither spam nor ham fails at once.
//! 9. A panic while processing a row (in a listener, say) is a failed try
//!    of that row: it never leaves the worker, and the row ends `failed`
//!    after the limit instead of panicking every round.

use super::{BLOB_TIMEOUT, Owner, STORE_TIMEOUT, SpamBayes, key_of, timed, unix_now};
use crate::{MailError, Result};
use rp_core::{AccountId, EmailId};
use rp_spam::bayes::Scope;
use rp_spam::engine::BoxFuture;
use rp_spam::metrics::Metrics;
use rp_spam::{Label, MessageView, Source, Trained};
use rp_store::StoreError;
use rp_store::spam::{
    BayesScopeOutcome, BayesTrainOutcome, BayesTraining, FEEDBACK_DONE, FEEDBACK_FAILED,
    FEEDBACK_GONE, FEEDBACK_LIMITED, FEEDBACK_PENDING, FEEDBACK_TRAINED, SpamFeedbackRecord,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Rows read at a time.
pub(crate) const BATCH: i64 = 100;
/// Rounds of one call of [`SpamBayes::run_feedback`].
const MAX_ROUNDS: usize = 20;
/// Tries before a row is given up (rule 8).
pub(crate) const MAX_ATTEMPTS: i32 = 20;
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
    /// Tells the listeners about `row`.
    /// Tells the listeners about `row`; an error if any of them failed.
    fn emit<'a>(
        &'a self,
        row: &'a SpamFeedbackRecord,
        event: &'a Trained<'a>,
    ) -> BoxFuture<'a, Result<()>>;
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
        let work: BoxFuture<'_, Result<bool>> = Box::pin(async move {
            match row.state.as_str() {
                FEEDBACK_PENDING => learn(io, policy, metrics, row).await,
                FEEDBACK_TRAINED => tell(io, row).await.map(|_| false),
                _ => Ok(false),
            }
        });
        let result = match CatchPanic(work).await {
            Ok(result) => result,
            Err(panic) => Err(backend(format!("processing the row panicked: {panic}"))),
        };
        match result {
            Ok(true) => run.trained += 1,
            Ok(false) => {}
            Err(error) => {
                // One failure per round: an outage of the store or the
                // blobs costs the first open row one try, not every row.
                tracing::warn!(row = %row.id, %error, "spam feedback row failed");
                io.failed(&row.id, &error.to_string()).await?;
                return Ok(run);
            }
        }
    }
    Ok(run)
}

/// A pending row: learn it, then tell the listeners. `true` if learned.
async fn learn(
    io: &dyn FeedbackIo,
    policy: Policy,
    metrics: &Metrics,
    row: &SpamFeedbackRecord,
) -> Result<bool> {
    let Some(label) = Label::parse(&row.label) else {
        io.set_state(&row.id, FEEDBACK_PENDING, FEEDBACK_FAILED)
            .await?;
        return Ok(false);
    };
    // Rule 3.
    let since = io.now() - DAY;
    if io.learned_since(row.account, since).await? >= policy.daily_limit {
        io.set_state(&row.id, FEEDBACK_PENDING, FEEDBACK_LIMITED)
            .await?;
        return Ok(false);
    }
    // Rule 5.
    let Some(loaded) = io.load(row.account, row.email).await? else {
        io.set_state(&row.id, FEEDBACK_PENDING, FEEDBACK_GONE)
            .await?;
        return Ok(false);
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
        return Ok(false);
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
    finish(io, row, &loaded, &prepared.view, label, previous).await?;
    Ok(true)
}

/// A row learned before a crash: tell the listeners now (rule 6).
async fn tell(io: &dyn FeedbackIo, row: &SpamFeedbackRecord) -> Result<()> {
    let Some(label) = Label::parse(&row.label) else {
        io.set_state(&row.id, FEEDBACK_TRAINED, FEEDBACK_DONE)
            .await?;
        return Ok(());
    };
    let Some(loaded) = io.load(row.account, row.email).await? else {
        // Learned, but nothing left to show the listeners.
        io.set_state(&row.id, FEEDBACK_TRAINED, FEEDBACK_DONE)
            .await?;
        return Ok(());
    };
    let prepared = io.prepare(loaded.raw.clone()).await?;
    let previous = row.previous.as_deref().and_then(Label::parse);
    finish(io, row, &loaded, &prepared.view, label, previous).await
}

/// Tells the listeners, if the lease is still ours, and ends the row.
async fn finish(
    io: &dyn FeedbackIo,
    row: &SpamFeedbackRecord,
    loaded: &Loaded,
    view: &MessageView,
    label: Label,
    previous: Option<Label>,
) -> Result<()> {
    // Rule 7: a node that lost the lease leaves the row `trained` for the
    // one that has it.
    if !io.holds_lease().await? {
        return Ok(());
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
    };
    // Rule 6: a listener that failed leaves the row `trained`, to be
    // told again.
    io.emit(row, &event).await?;
    io.set_state(&row.id, FEEDBACK_TRAINED, FEEDBACK_DONE)
        .await?;
    Ok(())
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

    fn emit<'b>(
        &'b self,
        _row: &'b SpamFeedbackRecord,
        event: &'b Trained<'b>,
    ) -> BoxFuture<'b, Result<()>> {
        Box::pin(self.bayes.announce(event))
    }
}

impl SpamBayes {
    /// Works the feedback queue until it is empty, for at most a few
    /// batches. Safe on every node: only the lease holder works.
    pub async fn run_feedback(&self) -> Result<FeedbackRun> {
        let io = StoreIo::new(self);
        let mut total = FeedbackRun::default();
        for _ in 0..MAX_ROUNDS {
            let policy = Policy::from_settings(&self.engine.settings().0);
            let run = round(&io, policy, self.engine.metrics()).await?;
            total.rows += run.rows;
            total.trained += run.trained;
            total.not_leader = run.not_leader;
            if !run.more || run.not_leader {
                break;
            }
        }
        Ok(total)
    }
}
