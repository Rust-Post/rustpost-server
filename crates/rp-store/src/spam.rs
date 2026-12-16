//! The content filter engine's storage (docs/spam-engine.md 9). One trait
//! per area, so each area's code lives in files of its own; `SpamStore`
//! is all of them, and [`crate::Store::spam`] hands it out. Only `rp-mail`
//! calls it.
//!
//! The store keeps rows; what they mean is `rp-spam`'s business and what
//! may be saved is `rp-mail`'s.

use crate::Result;
use async_trait::async_trait;
use rp_core::{AccountId, BlobHash, OrgId};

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

/// The Bayesian classifier's tokens and trainings, and the feedback queue
/// (docs/spam-engine.md 5 bayes, 8). Lane B.
#[async_trait]
pub trait BayesStore: Send + Sync + 'static {}

/// Sender reputation and correspondents (docs/spam-engine.md 5
/// reputation). Lane C.
#[async_trait]
pub trait ReputationStore: Send + Sync + 'static {}

/// Campaign fingerprints (docs/spam-engine.md 5 campaign). Lane C.
#[async_trait]
pub trait CampaignStore: Send + Sync + 'static {}

/// The job kind of a model training.
pub const JOB_TRAIN_MODEL: &str = "train-model";

/// One labelled message of the model corpus. The digest identifies it: a
/// message labelled again replaces its row (a correction flips the label).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorpusSample {
    /// SHA-256 of Message-ID and body.
    pub digest: Vec<u8>,
    /// `spam` or `ham`.
    pub label: String,
    /// `user`, `admin` or `import`.
    pub source: String,
    pub extractor_version: i64,
    /// `u32` hash and `f32` value pairs, little-endian.
    pub features: Vec<u8>,
    pub org: Option<OrgId>,
    /// When it was (last) labelled.
    pub created_at: i64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CorpusCounts {
    pub spam: i64,
    pub ham: i64,
    /// When the newest sample was labelled.
    pub newest: Option<i64>,
}

/// A stored model version, without its weights.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelRecord {
    pub id: String,
    /// Assigned by the store, growing.
    pub version: i64,
    pub created_at: i64,
    pub dimension_bits: i64,
    pub extractor_version: i64,
    /// JSON.
    pub metrics: String,
    pub samples: i64,
    pub active: bool,
    pub activated_at: Option<i64>,
    /// Unique per activation, growing: set each time the version becomes
    /// the active one, so a version activated again is told apart.
    pub activation: Option<i64>,
    pub created_by: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewModel {
    pub id: String,
    pub created_at: i64,
    pub dimension_bits: i64,
    pub extractor_version: i64,
    pub weights: Vec<u8>,
    pub metrics: String,
    pub samples: i64,
    pub created_by: String,
}

/// What an activation requires of the model active when it happens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActiveGuard {
    /// Whatever is active (an administrator's choice).
    Any,
    /// Only if the activation with this number, or none, is still the
    /// current one (a training that compared its model against it). A
    /// version activated away and back again has a new number.
    Expect(Option<i64>),
}

/// The job a write is made for: the store refuses the write when the job
/// is not running for `owner` when it acts (taken over or cancelled).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobFence {
    pub job: String,
    pub owner: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Activation {
    /// The model is active now (it may have been already).
    Activated,
    NotFound,
    /// The guard failed: this one is active instead.
    Changed {
        active: Option<String>,
    },
    /// The fence's job is no longer its owner's; nothing changed.
    Fenced,
}

/// Statistical models and their corpus (docs/spam-engine.md 5 ml). Lane E.
#[async_trait]
pub trait ModelStore: Send + Sync + 'static {
    /// Adds the sample, or replaces the one with its digest.
    async fn put_corpus_sample(&self, sample: CorpusSample) -> Result<()>;
    /// Samples per label of this extractor version.
    async fn corpus_counts(&self, extractor_version: i64) -> Result<CorpusCounts>;
    /// Samples of one label and extractor version, newest first, after
    /// `(created_at, digest)` when given.
    async fn corpus_page(
        &self,
        label: &str,
        extractor_version: i64,
        after: Option<(i64, Vec<u8>)>,
        limit: i64,
    ) -> Result<Vec<CorpusSample>>;
    /// Deletes the oldest samples of `label` beyond the newest `keep`, and
    /// samples of other extractor versions than `extractor_version`.
    async fn trim_corpus(&self, label: &str, keep: i64, extractor_version: i64) -> Result<u64>;

    /// Stores a new, inactive version and returns it with its number;
    /// `None` when `fence` fails.
    async fn insert_model(
        &self,
        model: NewModel,
        fence: Option<JobFence>,
    ) -> Result<Option<ModelRecord>>;
    /// Every version, newest first.
    async fn models(&self) -> Result<Vec<ModelRecord>>;
    async fn model(&self, id: &str) -> Result<Option<ModelRecord>>;
    async fn active_model(&self) -> Result<Option<ModelRecord>>;
    async fn model_weights(&self, id: &str) -> Result<Option<Vec<u8>>>;
    /// Makes `id` the only active version if `guard` holds, and bumps the
    /// antispam revision when that changed anything. Activations are
    /// serialized: of two racing ones with the same `Expect` guard, one
    /// sees the other's result.
    async fn activate_model(
        &self,
        id: &str,
        guard: ActiveGuard,
        fence: Option<JobFence>,
        now: i64,
    ) -> Result<Activation>;
    /// Deletes inactive versions other than the newest `keep` ones.
    async fn prune_models(&self, keep: i64) -> Result<u64>;

    /// Like [`SpamEngineStore::claim_spam_job`], for jobs of kind
    /// [`JOB_TRAIN_MODEL`] only.
    async fn claim_model_job(
        &self,
        owner: &str,
        now: i64,
        lease_until: i64,
    ) -> Result<Option<SpamJobRecord>>;
    /// Whether a training job is queued, or running with a lease that has
    /// not run out at `now`.
    async fn model_job_pending(&self, now: i64) -> Result<bool>;
    /// When the newest training job that ended (done or failed) ended.
    async fn last_model_job_end(&self) -> Result<Option<i64>>;
}

/// Everything the engine stores.
pub trait SpamStore:
    SpamEngineStore + BayesStore + ReputationStore + CampaignStore + ModelStore
{
}

impl<T> SpamStore for T where
    T: SpamEngineStore + BayesStore + ReputationStore + CampaignStore + ModelStore
{
}
