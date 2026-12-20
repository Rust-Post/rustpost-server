//! Learning from users and administrators for the Bayesian classifier
//! (docs/spam-engine.md 5 bayes, 8): the feedback queue and its worker,
//! training jobs, the classifier's statistics and resets, and the store
//! adapter the `bayes` analyzer reads through.
//!
//! Rules this module keeps (the queue's own are in [`feedback`]):
//!
//! 1. Only an explicit user move into or out of Junk ([`Mail::spam_feedback`],
//!    called by IMAP and JMAP), an administrator's job and an imported
//!    file train. Delivery, Sieve, MCP and synchronisation never call
//!    into this module (docs/spam-engine.md rule 5).
//! 2. User feedback trains that user's scope and that user's domain's
//!    scope, and the global scope only with `bayes.globalFromFeedback`
//!    (rule 7). Administrator training of a mailbox trains the global
//!    scope and the account's domain; imported files the global scope.
//! 3. Queueing feedback never fails or slows the user's move: the rows are
//!    written within a time limit and an error is logged, not returned.
//!    Nothing is queued until this process runs the worker
//!    ([`Mail::enable_spam_learning`]), so nothing piles up without one.
//! 4. Tokenising runs on the blocking pool, a batch at a time; no job holds
//!    more than one batch of messages, and file trainings held in memory on
//!    this node stay under [`MAX_HELD_BYTES`] in all.

mod feedback;
mod jobs;
#[cfg(test)]
mod model_tests;
#[cfg(test)]
mod tests;

pub use feedback::FeedbackRun;
pub use jobs::{FileFormat, JOB_TRAIN_FILE, JOB_TRAIN_MAILBOX, MAX_HELD_BYTES, Mbox, split_mbox};
pub use rp_spam::{Label, Source};

use crate::{Mail, MailError, Result};
use rp_core::{AccountId, EmailId, MailboxId, domain_of};
use rp_spam::bayes::{BayesData, Counts, Scope, Totals};
use rp_spam::engine::BoxFuture;
use rp_spam::{Engine, MessageView, Trained, TrainingListener};
use rp_store::spam::{
    BayesScopeKey, BayesScopeOutcome, BayesStats, BayesTrainOutcome, BayesTraining,
    SpamFeedbackRecord, SpamJobRecord,
};
use rp_store::{Store, StoreError};
use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// How long queueing feedback may take before it is given up (rule 3).
const ENQUEUE_TIMEOUT: Duration = Duration::from_secs(5);
/// Time limits of the worker's reads and writes.
const STORE_TIMEOUT: Duration = Duration::from_secs(30);
const BLOB_TIMEOUT: Duration = Duration::from_secs(60);
const LISTENER_TIMEOUT: Duration = Duration::from_secs(30);
/// How often the queue and the jobs are looked at.
const WORK_EVERY: Duration = Duration::from_secs(5);
/// The daily cleanup: expiry, orphans, old queue rows.
const CLEANUP_EVERY: i64 = 24 * 3600;
const CLEANUP_JOB: &str = "spam-bayes-cleanup";
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(1800);
/// Finished queue rows are kept this long.
const FEEDBACK_KEEP: i64 = 7 * 24 * 3600;

pub(crate) fn unix_now() -> i64 {
    crate::unix_now()
}

/// A scope as the store names it.
pub(crate) fn key_of(scope: &Scope) -> BayesScopeKey {
    BayesScopeKey::new(scope.kind(), scope.id())
}

async fn timed<T>(
    limit: Duration,
    what: &'static str,
    work: impl Future<Output = Result<T>>,
) -> Result<T> {
    match tokio::time::timeout(limit, work).await {
        Ok(result) => result,
        Err(_) => Err(MailError::Store(StoreError::Backend(format!(
            "{what} took longer than {}s",
            limit.as_secs()
        )))),
    }
}

/// What an explicit move between two mailboxes teaches, by their roles
/// (docs/spam-engine.md 8): into Junk from anywhere but Trash is spam;
/// out of Junk into anywhere but Trash is ham. `None`: nothing.
pub fn label_for_move(from: Option<&str>, to: Option<&str>) -> Option<Label> {
    let junk = |role: Option<&str>| role == Some("junk");
    let trash = |role: Option<&str>| role == Some("trash");
    if junk(to) && !junk(from) && !trash(from) {
        Some(Label::Spam)
    } else if junk(from) && !junk(to) && !trash(to) {
        Some(Label::Ham)
    } else {
        None
    }
}

/// What a change of an email's mailboxes teaches (JMAP `Email/set`), from
/// its mailboxes (id and role) before and after, with the role of the
/// mailbox it came from for the metrics. Gaining Junk while it was in no
/// Trash is spam; losing Junk while gaining a mailbox that is neither
/// Trash nor Junk is ham. `None`: nothing.
pub fn label_for_change(
    before: &[(MailboxId, Option<&str>)],
    after: &[(MailboxId, Option<&str>)],
) -> Option<(Label, Option<String>)> {
    let has =
        |set: &[(MailboxId, Option<&str>)], role: &str| set.iter().any(|(_, r)| *r == Some(role));
    let (junk_before, junk_after) = (has(before, "junk"), has(after, "junk"));
    if junk_after && !junk_before && !has(before, "trash") {
        let from = before.iter().find_map(|(_, role)| *role).map(str::to_owned);
        return Some((Label::Spam, from));
    }
    let gained_other = after.iter().any(|(id, role)| {
        !before.iter().any(|(b, _)| b == id) && *role != Some("trash") && *role != Some("junk")
    });
    if junk_before && !junk_after && gained_other {
        return Some((Label::Ham, Some("junk".into())));
    }
    None
}

impl Mail {
    /// Turns queueing of spam feedback on, for this `Mail` and its
    /// clones ([`spawn`] does it when the worker starts). Off, the hooks of
    /// IMAP and JMAP queue nothing, so no rows pile up on a server where
    /// nothing would ever work them.
    pub fn enable_spam_learning(&self) {
        self.spam_learning
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether moves into and out of Junk are queued for learning.
    pub fn spam_learning(&self) -> bool {
        self.spam_learning.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Queues what a user's explicit move into or out of Junk teaches the
    /// classifiers (rules 1 and 3): one row per email, processed later by
    /// the worker of [`SpamBayes`]. Never fails: an error is logged.
    pub async fn spam_feedback(
        &self,
        account: AccountId,
        emails: &[EmailId],
        label: Label,
        source_role: Option<&str>,
    ) {
        if emails.is_empty() || !self.spam_learning() {
            return;
        }
        let now = unix_now();
        let rows: Vec<SpamFeedbackRecord> = emails
            .iter()
            .map(|email| SpamFeedbackRecord {
                id: uuid::Uuid::now_v7().simple().to_string(),
                account,
                email: *email,
                label: label.as_str().to_owned(),
                source: Source::User.as_str().to_owned(),
                mailbox_role: source_role.map(str::to_owned),
                created_at: now,
                state: rp_store::spam::FEEDBACK_PENDING.to_owned(),
                attempts: 0,
                error: None,
                previous: None,
                processed_at: None,
            })
            .collect();
        let count = rows.len();
        let store = self.store.clone();
        let written = timed(ENQUEUE_TIMEOUT, "queueing spam feedback", async move {
            Ok(store.spam().add_spam_feedback(rows).await?)
        })
        .await;
        if let Err(error) = written {
            tracing::warn!(%account, count, %error, "spam feedback was not queued");
        }
    }
}

/// The engine settings as saved by the console (defaults when none were
/// saved, or when the saved document cannot be read), and their version:
/// for the command line, which runs without a server's engine.
pub async fn stored_settings(mail: &Mail) -> Result<(rp_spam::Settings, i64)> {
    let record = mail.store.spam().spam_settings().await?;
    let settings = match record.document.as_deref() {
        None => rp_spam::Settings::default(),
        Some(document) => serde_json::from_str(document).unwrap_or_else(|error| {
            tracing::warn!(%error, "the saved engine settings cannot be read; using the defaults");
            rp_spam::Settings::default()
        }),
    };
    Ok((settings, record.version))
}

/// The store as the `bayes` analyzer reads it. Only reads (bayes rule 4).
pub struct StoreData {
    store: Arc<dyn Store>,
    key: Mutex<Option<[u8; 16]>>,
}

impl StoreData {
    pub fn new(mail: &Mail) -> Self {
        Self {
            store: mail.store.clone(),
            key: Mutex::new(None),
        }
    }
}

/// The adapter to give `rp_spam::bayes::BayesAnalyzer::new`.
pub fn analyzer_data(mail: &Mail) -> Arc<dyn BayesData> {
    Arc::new(StoreData::new(mail))
}

impl BayesData for StoreData {
    fn token_key(&self) -> BoxFuture<'_, std::result::Result<Option<[u8; 16]>, String>> {
        Box::pin(async move {
            if let Ok(key) = self.key.lock()
                && let Some(key) = *key
            {
                return Ok(Some(key));
            }
            let stored = self
                .store
                .spam()
                .bayes_token_key()
                .await
                .map_err(|e| e.to_string())?;
            let key = stored.as_deref().and_then(rp_spam::tokenize::key);
            if let (Some(key), Ok(mut cached)) = (key, self.key.lock()) {
                *cached = Some(key);
            }
            Ok(key)
        })
    }

    fn totals<'a>(
        &'a self,
        scopes: &'a [Scope],
    ) -> BoxFuture<'a, std::result::Result<Vec<Totals>, String>> {
        Box::pin(async move {
            let keys: Vec<BayesScopeKey> = scopes.iter().map(key_of).collect();
            let totals = self
                .store
                .spam()
                .bayes_totals(&keys)
                .await
                .map_err(|e| e.to_string())?;
            Ok(totals
                .into_iter()
                .map(|(spam, ham)| Totals { spam, ham })
                .collect())
        })
    }

    fn counts<'a>(
        &'a self,
        scopes: &'a [Scope],
        hashes: &'a [u64],
    ) -> BoxFuture<'a, std::result::Result<Vec<HashMap<u64, Counts>>, String>> {
        Box::pin(async move {
            let keys: Vec<BayesScopeKey> = scopes.iter().map(key_of).collect();
            let found = self
                .store
                .spam()
                .bayes_counts(&keys, hashes)
                .await
                .map_err(|e| e.to_string())?;
            let mut out = vec![HashMap::new(); scopes.len()];
            for count in found {
                if let Some(map) = out.get_mut(count.scope) {
                    map.insert(
                        count.hash,
                        Counts {
                            spam: count.spam,
                            ham: count.ham,
                        },
                    );
                }
            }
            Ok(out)
        })
    }
}

/// Why a request of the console or the command line was refused.
#[derive(Debug, thiserror::Error)]
pub enum BayesError {
    #[error("invalid {field}: {code}")]
    Invalid {
        field: &'static str,
        code: &'static str,
    },
    #[error("not found: {0}")]
    NotFound(&'static str),
    /// This node holds as many file bytes as it may.
    #[error("too many file trainings at once")]
    Busy,
    #[error(transparent)]
    Mail(#[from] MailError),
}

impl From<StoreError> for BayesError {
    fn from(error: StoreError) -> Self {
        Self::Mail(error.into())
    }
}

/// What a reset forgets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResetTarget {
    All,
    Global,
    Domain(String),
    /// An address of the user.
    User(String),
}

impl ResetTarget {
    /// `all`, `global`, `domain:<name>` or `user:<address>`.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        match text {
            "all" => return Some(Self::All),
            "global" => return Some(Self::Global),
            _ => {}
        }
        let (kind, rest) = text.split_once(':')?;
        let rest = rest.trim().to_lowercase();
        if rest.is_empty() {
            return None;
        }
        match kind {
            "domain" => Some(Self::Domain(rest)),
            "user" if rest.contains('@') => Some(Self::User(rest)),
            _ => None,
        }
    }
}

/// Counts of one training run.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct TrainCounts {
    /// Messages looked at.
    pub processed: u64,
    /// Learned for the first time in at least one scope.
    pub trained: u64,
    /// Already learned with this label everywhere.
    pub unchanged: u64,
    /// Learned before with the other label, now reversed.
    pub corrected: u64,
    /// Could not be read or parsed.
    pub skipped: u64,
}

impl TrainCounts {
    fn count(&mut self, outcomes: &[BayesScopeOutcome]) {
        self.processed += 1;
        if outcomes.contains(&BayesScopeOutcome::Corrected) {
            self.corrected += 1;
        } else if outcomes.contains(&BayesScopeOutcome::Added) {
            self.trained += 1;
        } else {
            self.unchanged += 1;
        }
    }
}

/// What a training job teaches, and to whom.
#[derive(Clone, Copy)]
pub(crate) struct Lesson<'a> {
    pub label: Label,
    pub source: Source,
    pub scopes: &'a [Scope],
    pub owner: &'a Owner,
}

/// Who a message is learned for, for the listeners.
#[derive(Clone, Debug, Default)]
pub(crate) struct Owner {
    pub account: Option<String>,
    pub org: Option<String>,
    pub domain: Option<String>,
}

/// The classifier's learning on this node: the feedback worker, training
/// jobs, statistics and resets.
pub struct SpamBayes {
    mail: Mail,
    engine: Arc<Engine>,
    listeners: Vec<Arc<dyn TrainingListener>>,
    node: String,
    key: Mutex<Option<[u8; 16]>>,
    /// Bytes of file trainings this node holds in memory.
    held: Arc<AtomicUsize>,
    /// When this node last ran the cleanup.
    last_cleanup: Mutex<i64>,
    /// The listeners that failed lately (queue rule 6).
    learners: Mutex<feedback::Learners>,
    /// How long one listener may take to learn one message.
    listener_timeout: Duration,
}

impl SpamBayes {
    /// `listeners` hear of every message learned (docs/spam-engine.md 8
    /// step 4); `node` names this process in leases.
    pub fn new(
        mail: Mail,
        engine: Arc<Engine>,
        listeners: Vec<Arc<dyn TrainingListener>>,
        node: impl Into<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            mail,
            engine,
            listeners,
            node: node.into(),
            key: Mutex::new(None),
            held: Arc::new(AtomicUsize::new(0)),
            last_cleanup: Mutex::new(0),
            learners: Mutex::new(feedback::Learners::default()),
            listener_timeout: LISTENER_TIMEOUT,
        })
    }

    fn store(&self) -> &Arc<dyn Store> {
        &self.mail.store
    }

    pub fn node(&self) -> &str {
        &self.node
    }

    /// Whether this node could hold `bytes` more of file trainings now
    /// (a hint for refusing an upload before reading it).
    pub fn has_room(&self, bytes: usize) -> bool {
        self.held.load(std::sync::atomic::Ordering::SeqCst) + bytes <= MAX_HELD_BYTES
    }

    /// The hashing key, made on first use.
    async fn key(&self) -> Result<[u8; 16]> {
        if let Ok(key) = self.key.lock()
            && let Some(key) = *key
        {
            return Ok(key);
        }
        let mut candidate = [0u8; rp_spam::tokenize::SECRET_LEN];
        getrandom::fill(&mut candidate).map_err(|e| MailError::Random(e.to_string()))?;
        let store = self.store().clone();
        let stored = timed(STORE_TIMEOUT, "reading the token key", async move {
            Ok(store.spam().spam_token_key(&candidate).await?)
        })
        .await?;
        let key = rp_spam::tokenize::key(&stored).ok_or(MailError::CorruptMeta)?;
        if let Ok(mut cached) = self.key.lock() {
            *cached = Some(key);
        }
        Ok(key)
    }

    /// Parses and tokenises messages on the blocking pool, all in one task
    /// (rule 4).
    pub(crate) async fn prepare(
        &self,
        raws: Vec<Arc<Vec<u8>>>,
    ) -> Result<Vec<(MessageView, Vec<u64>)>> {
        let key = self.key().await?;
        let settings = self.engine.settings().0;
        let limits = settings.limits.clone();
        let max_tokens = settings.bayes.max_tokens;
        tokio::task::spawn_blocking(move || {
            raws.iter()
                .map(|raw| {
                    let view = MessageView::parse(raw, &limits);
                    let hashes = rp_spam::tokenize::hashes(&view, max_tokens, &key);
                    (view, hashes)
                })
                .collect()
        })
        .await
        .map_err(|e| MailError::Store(StoreError::Backend(format!("tokenizing failed: {e}"))))
    }

    pub(crate) async fn train(&self, training: BayesTraining) -> Result<BayesTrainOutcome> {
        let store = self.store().clone();
        timed(STORE_TIMEOUT, "training", async move {
            Ok(store.spam().bayes_train(training).await?)
        })
        .await
    }

    /// Tells every listener, each within its time limit; an error names
    /// those that failed or timed out (the others were told).
    pub(crate) async fn announce(&self, event: &Trained<'_>) -> Result<()> {
        let mut failed = Vec::new();
        for listener in &self.listeners {
            match tokio::time::timeout(self.listener_timeout, listener.trained(event)).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => {
                    tracing::warn!(listener = listener.name(), %error, "a learner failed");
                    failed.push(listener.name());
                }
                Err(_) => {
                    tracing::warn!(listener = listener.name(), "a learner timed out");
                    failed.push(listener.name());
                }
            }
        }
        if failed.is_empty() {
            Ok(())
        } else {
            Err(MailError::Store(StoreError::Backend(format!(
                "learners failed: {}",
                failed.join(", ")
            ))))
        }
    }

    /// Learns one message in `scopes` and tells the listeners (an
    /// administrator's or an import's training; no feedback row).
    pub(crate) async fn learn(
        &self,
        view: &MessageView,
        raw: &[u8],
        hashes: Vec<u64>,
        lesson: &Lesson<'_>,
    ) -> Result<Vec<BayesScopeOutcome>> {
        let Lesson {
            label,
            source,
            scopes,
            owner,
        } = *lesson;
        let outcome = self
            .train(BayesTraining {
                scopes: scopes.iter().map(key_of).collect(),
                digest: view.digest.to_vec(),
                label: label.as_str().to_owned(),
                source: source.as_str().to_owned(),
                hashes,
                now: unix_now(),
                feedback: None,
            })
            .await?;
        let BayesTrainOutcome::Trained(outcomes) = outcome else {
            return Ok(Vec::new());
        };
        let changed = outcomes
            .iter()
            .filter(|o| **o != BayesScopeOutcome::Unchanged)
            .count() as u64;
        self.engine.metrics().training("bayes", changed);
        let previous = match outcomes.first() {
            Some(BayesScopeOutcome::Corrected) => Some(label.other()),
            Some(BayesScopeOutcome::Unchanged) => Some(label),
            _ => None,
        };
        self.announce(&Trained {
            view,
            raw,
            label,
            previous,
            source,
            account: owner.account.as_deref(),
            org: owner.org.as_deref(),
            domain: owner.domain.as_deref(),
            given: rp_spam::Given::now(),
        })
        .await
        .map_err(|error| {
            // A job's learners are told once; the administrator runs the
            // job again to retell them (training is idempotent).
            tracing::warn!(%error, "a training job's message was not told to every learner");
        })
        .ok();
        Ok(outcomes)
    }

    /// Learns raw messages (the command line's import): global scope,
    /// [`Source::Import`].
    pub async fn train_messages(&self, raws: Vec<Vec<u8>>, label: Label) -> Result<TrainCounts> {
        let raws: Vec<Arc<Vec<u8>>> = raws.into_iter().map(Arc::new).collect();
        let prepared = self.prepare(raws.clone()).await?;
        let mut counts = TrainCounts::default();
        for (raw, (view, hashes)) in raws.iter().zip(prepared) {
            // Not a message (a Maildir's index file, say): nothing to learn.
            if view.fields.is_empty() {
                counts.processed += 1;
                counts.skipped += 1;
                continue;
            }
            let outcomes = self
                .learn(
                    &view,
                    raw,
                    hashes,
                    &Lesson {
                        label,
                        source: Source::Import,
                        scopes: &[Scope::Global],
                        owner: &Owner::default(),
                    },
                )
                .await?;
            counts.count(&outcomes);
        }
        Ok(counts)
    }

    /// The classifier's numbers for the console: per kind of scope, and
    /// the `top` scopes with the most messages.
    pub async fn stats(&self, top: i64) -> Result<BayesStats> {
        Ok(self.store().spam().bayes_stats(top).await?)
    }

    /// Each learner's retellings, cluster-wide (queue rule 6): what is
    /// still to tell it, and what it was told again and given up for.
    pub async fn learner_stats(&self) -> Result<Vec<rp_store::spam::SpamLearnerStats>> {
        Ok(self.store().spam().spam_learner_stats().await?)
    }

    /// Forgets what a scope learned, or everything. Returns how many
    /// scopes went.
    pub async fn reset(&self, target: &ResetTarget) -> std::result::Result<u64, BayesError> {
        let spam = self.store().spam();
        let key = match target {
            ResetTarget::All => return Ok(spam.bayes_reset(None).await?),
            ResetTarget::Global => key_of(&Scope::Global),
            ResetTarget::Domain(domain) => key_of(&Scope::Domain(domain.clone())),
            ResetTarget::User(address) => {
                let account = self
                    .mail
                    .lookup_recipient(address)
                    .await?
                    .ok_or(BayesError::NotFound("user"))?;
                key_of(&Scope::User(account.id.to_string()))
            }
        };
        Ok(spam.bayes_reset(Some(&key)).await?)
    }

    /// Deletes tokens and trainings older than `bayes.tokenTtlDays`, user
    /// scopes of deleted accounts and old queue rows. At most once a day
    /// per node, and one node at a time.
    pub async fn cleanup(&self) -> Result<u64> {
        let now = unix_now();
        {
            let Ok(last) = self.last_cleanup.lock() else {
                return Ok(0);
            };
            if now - *last < CLEANUP_EVERY {
                return Ok(0);
            }
        }
        if !self
            .store()
            .claim_job(CLEANUP_JOB, &self.node, now, now + 3600)
            .await?
        {
            return Ok(0);
        }
        if let Ok(mut last) = self.last_cleanup.lock() {
            *last = now;
        }
        let ttl = self.engine.settings().0.bayes.token_ttl_days as i64 * 86_400;
        let spam = self.store().spam();
        let expired = spam.bayes_expire(now.saturating_sub(ttl)).await?;
        let orphans = spam.bayes_drop_orphans().await?;
        let purged = spam.purge_spam_feedback(now - FEEDBACK_KEEP).await?;
        tracing::info!(expired, orphans, purged, "Bayes cleanup done");
        Ok(expired)
    }

    pub async fn jobs(&self, limit: i64) -> Result<Vec<SpamJobRecord>> {
        let jobs = self.store().spam().spam_jobs(limit).await?;
        Ok(jobs
            .into_iter()
            .filter(|j| j.kind == JOB_TRAIN_FILE || j.kind == JOB_TRAIN_MAILBOX)
            .collect())
    }

    pub async fn job(&self, id: &str) -> Result<Option<SpamJobRecord>> {
        Ok(self
            .store()
            .spam()
            .spam_job(id)
            .await?
            .filter(|j| j.kind == JOB_TRAIN_FILE || j.kind == JOB_TRAIN_MAILBOX))
    }

    /// `false` if the job had ended (or is not a training job).
    pub async fn cancel_job(&self, id: &str) -> Result<bool> {
        if self.job(id).await?.is_none() {
            return Ok(false);
        }
        Ok(self.store().spam().cancel_spam_job(id, unix_now()).await?)
    }

    /// Who owns an account's mail, for scopes and listeners.
    pub(crate) async fn owner(&self, account: AccountId) -> Result<Option<Owner>> {
        let store = self.store().clone();
        let info = timed(STORE_TIMEOUT, "reading the account", async move {
            Ok(store.account_info(account).await?)
        })
        .await?;
        Ok(info.map(|info| Owner {
            account: Some(account.to_string()),
            org: Some(info.account.org_id.to_string()),
            domain: domain_of(&info.account.login).map(str::to_lowercase),
        }))
    }
}

/// Runs the feedback worker and the training jobs on this node until the
/// task is aborted, and turns queueing of feedback on
/// ([`Mail::enable_spam_learning`]). Every node may run it: the queue is worked by one node
/// at a time (a job lease), and jobs are claimed one by one.
pub fn spawn(bayes: Arc<SpamBayes>) -> tokio::task::JoinHandle<()> {
    bayes.mail.enable_spam_learning();
    tokio::spawn(async move {
        let queue = {
            let bayes = bayes.clone();
            async move {
                let mut tick = tokio::time::interval(WORK_EVERY);
                loop {
                    tick.tick().await;
                    match bayes.run_feedback().await {
                        Ok(run) if run.rows > 0 => {
                            tracing::info!(
                                rows = run.rows,
                                trained = run.trained,
                                "spam feedback learned"
                            );
                        }
                        Ok(_) => {}
                        Err(error) => tracing::warn!(%error, "spam feedback failed"),
                    }
                }
            }
        };
        // The cleanup has a loop of its own, so a slow expiry never holds
        // the queue up, and a time limit; a cleanup cut short is undone by
        // its transactions and runs again the next day.
        let cleanup = {
            let bayes = bayes.clone();
            async move {
                let mut tick = tokio::time::interval(Duration::from_secs(3600));
                loop {
                    tick.tick().await;
                    match tokio::time::timeout(CLEANUP_TIMEOUT, bayes.cleanup()).await {
                        Ok(Ok(_)) => {}
                        Ok(Err(error)) => tracing::warn!(%error, "Bayes cleanup failed"),
                        Err(_) => tracing::warn!("Bayes cleanup ran out of time"),
                    }
                }
            }
        };
        let jobs = async move {
            let mut tick = tokio::time::interval(WORK_EVERY);
            loop {
                tick.tick().await;
                match bayes.run_jobs().await {
                    Ok(0) => {}
                    Ok(jobs) => tracing::info!(jobs, "spam training jobs run"),
                    Err(error) => tracing::warn!(%error, "spam training jobs failed"),
                }
            }
        };
        tokio::join!(queue, cleanup, jobs);
    })
}
