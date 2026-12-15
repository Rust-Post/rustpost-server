//! The content filter engine's storage (docs/spam-engine.md 9). One trait
//! per area, so each area's code lives in files of its own; `SpamStore`
//! is all of them, and [`crate::Store::spam`] hands it out. Only `rp-mail`
//! calls it.
//!
//! The store keeps rows; what they mean is `rp-spam`'s business and what
//! may be saved is `rp-mail`'s.

use crate::Result;
use async_trait::async_trait;
use rp_core::{AccountId, BlobHash, EmailId, MailboxId, OrgId, Uid};

/// The engine settings row.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpamSettingsRecord {
    /// The saved document, `None` until the first save.
    pub document: Option<String>,
    /// Grows with every save; compare-and-set uses it.
    pub version: i64,
    pub updated_at: i64,
}

/// A domain's or a user's policy document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpamPolicyRecord {
    /// The domain name, or the account id.
    pub key: String,
    pub document: String,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct QuarantineRecord {
    pub id: String,
    pub org: OrgId,
    pub account: AccountId,
    pub rcpt: String,
    pub rcpt_domain: String,
    pub sender: String,
    pub subject: Option<String>,
    pub score: f64,
    pub reason: String,
    pub trace_id: Option<String>,
    pub blob_hash: BlobHash,
    pub size: i64,
    pub created_at: i64,
    pub expires_at: i64,
}

/// Which quarantined messages to list, newest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QuarantineQuery {
    /// Only these recipient domains; `None`: all.
    pub domains: Option<Vec<String>>,
    /// Only this account.
    pub account: Option<AccountId>,
    /// Continue after this `(created_at, id)`.
    pub before: Option<(i64, String)>,
    pub limit: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct DisagreementRecord {
    pub id: String,
    pub trace_id: Option<String>,
    pub occurred_at: i64,
    pub sender: String,
    pub subject: Option<String>,
    pub native: String,
    pub rspamd: String,
    pub native_score: f64,
    pub rspamd_score: f64,
    pub primary: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpamJobRecord {
    pub id: String,
    pub kind: String,
    /// queued, running, done, failed or cancelled.
    pub state: String,
    pub params: String,
    pub progress: String,
    pub error: Option<String>,
    pub created_by: String,
    pub created_at: i64,
    pub updated_at: i64,
    pub owner: Option<String>,
    pub lease_until: Option<i64>,
}

pub const JOB_QUEUED: &str = "queued";
pub const JOB_RUNNING: &str = "running";
pub const JOB_DONE: &str = "done";
pub const JOB_FAILED: &str = "failed";
pub const JOB_CANCELLED: &str = "cancelled";

/// Settings, policies, quarantine, disagreements and jobs.
#[async_trait]
pub trait SpamEngineStore: Send + Sync + 'static {
    async fn spam_settings(&self) -> Result<SpamSettingsRecord>;
    /// Saves the document if the stored version is still
    /// `expected_version`, and bumps the antispam revision. Returns the new
    /// version, or `None` when another save came first.
    async fn save_spam_settings(
        &self,
        document: &str,
        expected_version: i64,
        now: i64,
    ) -> Result<Option<i64>>;
    /// The classifiers' hashing key: the stored one, or `candidate` stored
    /// now if there was none. Every caller gets the same key.
    async fn spam_token_key(&self, candidate: &[u8]) -> Result<Vec<u8>>;

    async fn spam_domain_policies(&self) -> Result<Vec<SpamPolicyRecord>>;
    async fn spam_domain_policy(&self, domain: &str) -> Result<Option<SpamPolicyRecord>>;
    /// Creates or replaces; bumps the antispam revision.
    async fn put_spam_domain_policy(&self, domain: &str, document: &str, now: i64) -> Result<()>;
    /// Whether there was one; bumps the antispam revision if so.
    async fn delete_spam_domain_policy(&self, domain: &str) -> Result<bool>;

    async fn spam_user_preferences(&self, accounts: &[AccountId]) -> Result<Vec<SpamPolicyRecord>>;
    async fn put_spam_user_preference(
        &self,
        account: AccountId,
        document: &str,
        now: i64,
    ) -> Result<()>;

    /// Stores the entry and counts a reference to its blob, which the
    /// caller has stored already.
    async fn add_quarantine(&self, entry: QuarantineRecord) -> Result<()>;
    async fn quarantine(&self, query: QuarantineQuery) -> Result<Vec<QuarantineRecord>>;
    async fn quarantine_entry(&self, id: &str) -> Result<Option<QuarantineRecord>>;
    /// Removes the entry and its blob reference; returns it if it was
    /// there. Exactly one of two concurrent removals gets it.
    async fn take_quarantine(&self, id: &str, now: i64) -> Result<Option<QuarantineRecord>>;
    /// Ids of entries that expired at `now`, oldest first.
    async fn expired_quarantine(&self, now: i64, limit: i64) -> Result<Vec<String>>;

    async fn add_disagreement(&self, record: DisagreementRecord) -> Result<()>;
    /// Newest first, before `(occurred_at, id)` when given.
    async fn disagreements(
        &self,
        before: Option<(i64, String)>,
        limit: i64,
    ) -> Result<Vec<DisagreementRecord>>;
    async fn purge_disagreements(&self, before: i64) -> Result<u64>;

    async fn create_spam_job(&self, job: SpamJobRecord) -> Result<()>;
    async fn spam_job(&self, id: &str) -> Result<Option<SpamJobRecord>>;
    /// Newest first.
    async fn spam_jobs(&self, limit: i64) -> Result<Vec<SpamJobRecord>>;
    /// Takes the oldest queued job, or a running one whose lease ran out,
    /// for `owner` until `lease_until`.
    async fn claim_spam_job(
        &self,
        owner: &str,
        now: i64,
        lease_until: i64,
    ) -> Result<Option<SpamJobRecord>>;
    /// Records progress of a job `owner` holds, renewing the lease; `false`
    /// if the job is no longer this owner's or was cancelled (the worker
    /// must stop).
    async fn update_spam_job(
        &self,
        id: &str,
        owner: &str,
        progress: &str,
        lease_until: i64,
        now: i64,
    ) -> Result<bool>;
    /// Ends a job `owner` holds with `state` (done or failed).
    async fn finish_spam_job(
        &self,
        id: &str,
        owner: &str,
        state: &str,
        progress: &str,
        error: Option<&str>,
        now: i64,
    ) -> Result<bool>;
    /// Cancels a queued or running job; `false` if it had ended.
    async fn cancel_spam_job(&self, id: &str, now: i64) -> Result<bool>;
}

/// A scope of the Bayesian classifier: kind `global` (id ""), `domain` (a
/// domain name) or `user` (an account id).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BayesScopeKey {
    pub kind: String,
    pub id: String,
}

impl BayesScopeKey {
    pub fn new(kind: &str, id: &str) -> Self {
        Self {
            kind: kind.to_owned(),
            id: id.to_owned(),
        }
    }
}

/// One token's counts in one scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BayesTokenCount {
    /// Index into the scopes asked for.
    pub scope: usize,
    pub hash: u64,
    pub spam: u32,
    pub ham: u32,
}

/// One message learned in one or more scopes, in one transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BayesTraining {
    pub scopes: Vec<BayesScopeKey>,
    /// SHA-256 of the Message-ID and the body.
    pub digest: Vec<u8>,
    /// `spam` or `ham`.
    pub label: String,
    /// `user`, `admin` or `import`.
    pub source: String,
    /// Distinct token hashes.
    pub hashes: Vec<u64>,
    pub now: i64,
    /// The feedback row this training answers. When given, the training
    /// happens only while that row is `pending` and no later row of the
    /// same email exists (checked after the scopes are locked); the row
    /// becomes `trained` in the same transaction.
    pub feedback: Option<String>,
}

/// What a scope did with a training.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BayesScopeOutcome {
    /// First time this message was learned here.
    Added,
    /// Already learned with the same label: nothing changed.
    Unchanged,
    /// Learned before with the other label, which was reversed.
    Corrected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BayesTrainOutcome {
    /// Per scope, in the order given.
    Trained(Vec<BayesScopeOutcome>),
    /// The feedback row was no longer pending: another worker had it.
    Stale,
    /// A later row of the same email exists; this row is now
    /// `superseded` and nothing was learned.
    Superseded,
}

/// A row of the feedback queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpamFeedbackRecord {
    /// UUIDv7: sorts in insertion order.
    pub id: String,
    pub account: AccountId,
    pub email: EmailId,
    pub label: String,
    pub source: String,
    pub mailbox_role: Option<String>,
    pub created_at: i64,
    pub state: String,
    pub attempts: i32,
    pub error: Option<String>,
    pub previous: Option<String>,
    pub processed_at: Option<i64>,
}

pub const FEEDBACK_PENDING: &str = "pending";
pub const FEEDBACK_TRAINED: &str = "trained";
pub const FEEDBACK_DONE: &str = "done";
pub const FEEDBACK_SUPERSEDED: &str = "superseded";
pub const FEEDBACK_GONE: &str = "gone";
pub const FEEDBACK_LIMITED: &str = "limited";
pub const FEEDBACK_FAILED: &str = "failed";

/// A scope's numbers for the console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BayesScopeStats {
    pub scope: BayesScopeKey,
    pub spam: u64,
    pub ham: u64,
    /// Token rows.
    pub tokens: u64,
    pub last_trained: Option<i64>,
}

/// Per kind of scope.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BayesKindStats {
    pub kind: String,
    pub scopes: u64,
    pub spam: u64,
    pub ham: u64,
    pub last_trained: Option<i64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BayesStats {
    pub kinds: Vec<BayesKindStats>,
    /// The scopes with the most messages learned, with their token rows.
    pub top: Vec<BayesScopeStats>,
    /// Token rows in every scope.
    pub tokens: u64,
    /// Feedback rows waiting.
    pub pending_feedback: u64,
}

/// A message of a mailbox, for training from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BayesMailboxMessage {
    pub uid: Uid,
    pub email: EmailId,
    pub blob_hash: BlobHash,
}

/// The Bayesian classifier's tokens and trainings, and the feedback queue
/// (docs/spam-engine.md 5 bayes, 8). Lane B.
#[async_trait]
pub trait BayesStore: Send + Sync + 'static {
    /// The hashing key if one was made; never makes one (see
    /// [`SpamEngineStore::spam_token_key`]).
    async fn bayes_token_key(&self) -> Result<Option<Vec<u8>>>;
    /// `(spam, ham)` of each scope, in order; zero for a scope never
    /// trained.
    async fn bayes_totals(&self, scopes: &[BayesScopeKey]) -> Result<Vec<(u64, u64)>>;
    /// The counts of `hashes` in each scope; tokens never seen are left
    /// out.
    async fn bayes_counts(
        &self,
        scopes: &[BayesScopeKey],
        hashes: &[u64],
    ) -> Result<Vec<BayesTokenCount>>;
    /// Learns one message in its scopes, in one transaction that locks the
    /// scopes in a fixed order: the same digest and label again changes
    /// nothing; another label reverses the stored training and applies the
    /// new one.
    async fn bayes_train(&self, training: BayesTraining) -> Result<BayesTrainOutcome>;
    /// Deletes token rows not trained since `before`, and trainings not
    /// changed since then, a scope at a time. Returns token rows deleted.
    async fn bayes_expire(&self, before: i64) -> Result<u64>;
    /// Deletes user scopes whose account is gone. Returns how many.
    async fn bayes_drop_orphans(&self) -> Result<u64>;
    /// Forgets one scope, or every scope with `None`. Returns the scopes
    /// deleted.
    async fn bayes_reset(&self, scope: Option<&BayesScopeKey>) -> Result<u64>;
    async fn bayes_stats(&self, top: i64) -> Result<BayesStats>;
    async fn bayes_scope_stats(&self, scope: &BayesScopeKey) -> Result<Option<BayesScopeStats>>;

    /// Queues feedback rows; their state is ignored (`pending`).
    async fn add_spam_feedback(&self, rows: Vec<SpamFeedbackRecord>) -> Result<()>;
    /// The oldest `pending` and `trained` rows, in id order.
    async fn open_spam_feedback(&self, limit: i64) -> Result<Vec<SpamFeedbackRecord>>;
    async fn spam_feedback_row(&self, id: &str) -> Result<Option<SpamFeedbackRecord>>;
    /// Moves a row from `from` to `to`; `false` if it was not in `from`.
    async fn set_spam_feedback_state(
        &self,
        id: &str,
        from: &str,
        to: &str,
        error: Option<&str>,
        now: i64,
    ) -> Result<bool>;
    /// Counts a failed attempt of a `pending` or `trained` row; at
    /// `max_attempts` the row becomes `failed`. `false` if it was in
    /// neither state.
    async fn spam_feedback_failed(
        &self,
        id: &str,
        error: &str,
        max_attempts: i32,
        now: i64,
    ) -> Result<bool>;
    /// Rows of `account` learned (`trained` or `done`) since `since`.
    async fn spam_feedback_learned_since(&self, account: AccountId, since: i64) -> Result<u64>;
    /// Deletes finished rows created before `before`.
    async fn purge_spam_feedback(&self, before: i64) -> Result<u64>;

    /// Takes the oldest queued job of one of `kinds`, or a running one of
    /// them whose lease ran out (as [`SpamEngineStore::claim_spam_job`]).
    async fn claim_spam_job_of(
        &self,
        kinds: &[&str],
        owner: &str,
        now: i64,
        lease_until: i64,
    ) -> Result<Option<SpamJobRecord>>;
    /// Ends running jobs of `kinds` whose lease ran out as failed with
    /// `error`: work only the node that held them could do. Returns how
    /// many.
    async fn fail_abandoned_spam_jobs(&self, kinds: &[&str], now: i64, error: &str) -> Result<u64>;
    /// Up to `limit` messages of a mailbox after `after` (a UID), in UID
    /// order.
    async fn bayes_mailbox_page(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        after: Uid,
        limit: i64,
    ) -> Result<Vec<BayesMailboxMessage>>;
}

/// Sender reputation and correspondents (docs/spam-engine.md 5
/// reputation). Lane C.
#[async_trait]
pub trait ReputationStore: Send + Sync + 'static {}

/// Campaign fingerprints (docs/spam-engine.md 5 campaign). Lane C.
#[async_trait]
pub trait CampaignStore: Send + Sync + 'static {}

/// Statistical models and their corpus (docs/spam-engine.md 5 ml). Lane E.
#[async_trait]
pub trait ModelStore: Send + Sync + 'static {}

/// Everything the engine stores.
pub trait SpamStore:
    SpamEngineStore + BayesStore + ReputationStore + CampaignStore + ModelStore
{
}

impl<T> SpamStore for T where
    T: SpamEngineStore + BayesStore + ReputationStore + CampaignStore + ModelStore
{
}
