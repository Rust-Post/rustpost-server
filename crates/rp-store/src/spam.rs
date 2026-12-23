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
    /// `held`, or `releasing` while a release is delivering it.
    pub state: String,
}

pub const QUARANTINE_HELD: &str = "held";
pub const QUARANTINE_RELEASING: &str = "releasing";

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
    /// The installation secret the learners derive their hashing keys
    /// from (`rp_spam::tokenize::derive_key`): the stored one, or
    /// `candidate` stored now if there was none. Every caller gets the
    /// same secret.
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
    /// caller has stored already. `NotFound` if the account is gone.
    async fn add_quarantine(&self, entry: QuarantineRecord) -> Result<()>;
    async fn quarantine(&self, query: QuarantineQuery) -> Result<Vec<QuarantineRecord>>;
    async fn quarantine_entry(&self, id: &str) -> Result<Option<QuarantineRecord>>;
    /// Marks a held entry as being released, or one whose release started
    /// before `stale_before` and never finished; returns it then. Of two
    /// concurrent claims at most one gets it.
    async fn claim_quarantine_release(
        &self,
        id: &str,
        now: i64,
        stale_before: i64,
    ) -> Result<Option<QuarantineRecord>>;
    /// Removes the entry and its blob reference; returns it if it was
    /// there. With `claimed_at`, only the release that claimed it then may
    /// remove it; without, only a held entry (or one whose release started
    /// before `stale_before`) goes. Exactly one of two concurrent removals
    /// gets it.
    async fn take_quarantine(
        &self,
        id: &str,
        claimed_at: Option<i64>,
        stale_before: i64,
        now: i64,
    ) -> Result<Option<QuarantineRecord>>;
    /// Ids of entries that expired at `now`, oldest first.
    /// Leaves out entries whose release started at or after
    /// `stale_before`: they are not to be removed, and listing them would
    /// make a caller page over them forever.
    async fn expired_quarantine(
        &self,
        now: i64,
        stale_before: i64,
        limit: i64,
    ) -> Result<Vec<String>>;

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
    // Jobs are claimed by kind, each by the code that knows how to run it:
    // `BayesStore::claim_spam_job_of`, `ModelStore::claim_model_job`.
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

/// A learner to tell again about a learned feedback row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpamTellRetry {
    pub listener: String,
    pub error: String,
    /// Not before this time.
    pub next_try: i64,
    /// The listener answered "not yet" for this row: the record starts as
    /// one stall, no try spent (feedback queue rule 6).
    pub stalled: bool,
}

/// A learner due to be told again, with the row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpamTellDue {
    pub feedback: SpamFeedbackRecord,
    pub listener: String,
    /// Failed tries so far.
    pub attempts: i32,
    /// Rounds the message could not be read so far.
    pub stalls: i32,
    pub next_try: i64,
}

/// What became of a learner due to be told again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpamTellOutcome {
    /// It took the event: the record goes, counted as told again.
    Told,
    /// Too many tries or stalls: the record goes, counted as given up.
    GivenUp,
    /// Nothing is left to tell (the message or the row went).
    Dropped,
    /// Tell it again at `next_try`.
    Again {
        attempts: i32,
        stalls: i32,
        next_try: i64,
        error: String,
    },
}

/// A learner's retellings, cluster-wide.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SpamLearnerStats {
    pub listener: String,
    /// Events still to tell it again.
    pub retrying: u64,
    /// Of those, ones whose message could not be read at their last try.
    pub stalled: u64,
    /// Events it took after failing them, ever.
    pub retold: u64,
    /// Events it was given up for, ever.
    pub given_up: u64,
}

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
    /// Deletes user scopes whose account is gone and domain scopes whose
    /// domain is gone. Returns how many.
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
    /// Ends a `trained` row: it becomes `done`, the learners in `retries`
    /// are to be told again (one failed try each, or one stall for those
    /// that answered "not yet"), and the earlier rows of
    /// the same email have no learner left to tell (this row supersedes
    /// them). One transaction; `false` if the row was not `trained`.
    async fn finish_spam_feedback(
        &self,
        id: &str,
        retries: Vec<SpamTellRetry>,
        now: i64,
    ) -> Result<bool>;
    /// Learners due to be told again at `now`, soonest first.
    async fn due_spam_tells(&self, now: i64, limit: i64) -> Result<Vec<SpamTellDue>>;
    /// Records what became of a learner due to be told again (and counts
    /// it, for [`Self::spam_learner_stats`]), in one transaction.
    async fn settle_spam_tell(
        &self,
        id: &str,
        listener: &str,
        outcome: SpamTellOutcome,
    ) -> Result<()>;
    /// Every learner with something to tell again or a count, by name.
    async fn spam_learner_stats(&self) -> Result<Vec<SpamLearnerStats>>;
    /// Rows of `account` learned (`trained` or `done`) since `since`.
    async fn spam_feedback_learned_since(&self, account: AccountId, since: i64) -> Result<u64>;
    /// Deletes finished rows created before `before`.
    async fn purge_spam_feedback(&self, before: i64) -> Result<u64>;

    /// Takes the oldest queued job of one of `kinds`, or a running one of
    /// them whose lease ran out, for `owner` until `lease_until`; jobs of
    /// other kinds are never taken.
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

/// One reputation key's counters in one organization
/// (docs/spam-engine.md 5 reputation). Values are as of `updated_at`; the
/// key is a keyed hash, never the address itself.
#[derive(Clone, Debug, PartialEq)]
pub struct ReputationRecord {
    /// The organization, or "" for the global counters.
    pub org: String,
    /// address, domain or ip.
    pub kind: String,
    pub key: Vec<u8>,
    pub messages: f64,
    pub spam: f64,
    pub ham: f64,
    pub short: f64,
    pub first_seen: i64,
    pub updated_at: i64,
}

/// The half-lives counters decay with, in seconds.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HalfLives {
    pub long: f64,
    pub short: f64,
}

/// A spam or ham report of one message (docs/spam-engine.md 8), applied
/// once per reporter and message: the same label again changes nothing, the
/// other label moves the count from one to the other.
#[derive(Clone, Debug, PartialEq)]
pub struct SpamReport {
    /// The reporting account, or `admin`.
    pub reporter: String,
    /// The claim key ([`decide_claim`] rule 4): the copy's identity (from
    /// its token) for a reputation report, the fingerprint for a campaign
    /// report.
    pub digest: Vec<u8>,
    /// The organization the report counts for, "" for everyone.
    pub org: String,
    /// spam or ham.
    pub label: String,
    /// When the label was given, Unix seconds (expiry, decay).
    pub at: i64,
    /// Where the label falls in the order labels were given
    /// (`rp_spam::Given::key`, 16 bytes; empty sorts first): a
    /// reporter's label is replaced only by one given at the same point or
    /// later (docs/spam-engine.md 8, queue rule 10).
    pub order: Vec<u8>,
}

/// One reporter's claim on a copy or a campaign: the only record of what
/// their reports counted (docs/spam-engine.md 8, "reputation").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReportClaim {
    /// spam or ham.
    pub label: String,
    /// Where the label falls in the order labels were given
    /// (`rp_spam::Given::key`; empty sorts first).
    pub order: Vec<u8>,
    /// When the counted label was given, Unix seconds: what taking it back
    /// decays by.
    pub at: i64,
    /// When the label at `order` was given, Unix seconds: the claim must
    /// outlive it (rule 6), even where a repeat moved the order and not
    /// `at`. For an incoming report, its own `at`.
    pub ordered_at: i64,
    /// The keys `(kind, key hash)` it was counted on (reputation).
    pub keys: Vec<(String, Vec<u8>)>,
    /// The fingerprint it was counted on (campaigns).
    pub target: Option<i64>,
}

/// What [`decide_claim`] says to do, all in one transaction with the
/// claim locked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimDecision {
    /// The claim to store.
    pub claim: ReportClaim,
    /// Take back one of this label, given at this time, on the claim's
    /// keys (or target).
    pub undo: Option<(String, i64)>,
    /// Count one of this label, given at this time, on the claim's keys
    /// (or target).
    pub apply: Option<(String, i64)>,
    pub change: Option<ReportChange>,
}

/// Decides every report, from the claim stored for its reporter and claim
/// key (or none) and the incoming report: the claim to store and the
/// counts to change. `None`: nothing to write. Rules:
///
/// 1. A report whose order is below the stored claim's changes nothing:
///    a label told late never replaces one given after it.
/// 2. A report whose order is at or after the stored claim's, with the
///    same label, only advances the stored order: it counts nothing, and
///    a later label of the other kind told late (rule 1) then loses to it.
/// 3. A report whose order is at or after the stored claim's, with the
///    other label, takes the stored label back on the stored keys (as of
///    when it was given) and counts the new label on the stored keys,
///    never on the report's own keys. It does so while the claim lives,
///    whether or not the report brings keys of its own (a delivery record
///    may be gone).
/// 4. The claim key is the caller's, fixed when the copy was delivered:
///    a reputation report claims the copy's identity, carried in the
///    copy's token (one reporter, one copy, whatever message carries it;
///    one copy counts once in the global counters, on every node and in
///    every organization; two senders of one text are two copies); a
///    campaign report claims the fingerprint.
/// 5. A claim's keys (or target) are fixed by its first report. A later
///    report of the same claim from another presentation of the copy
///    (another network) does only rules 1 to 3, on the stored keys.
/// 6. A claim lives exactly as long as the counts it stands for and its
///    order (the store's purges and resets keep this): a campaign claim as
///    long as its fingerprint; a reputation claim until what it counted is
///    negligible and the label at its latest order (`ordered_at`, which a
///    repeat moves and `at` does not) is older than the purge window, so
///    no label told late outlives the claim that would refuse it. A reset
///    key leaves every claim counted on it; a claim left with no key
///    counts nothing but keeps its order: a report with a strictly later
///    order is a first report on its own keys, one at the same order is
///    the same event told again and changes nothing, an older one changes
///    nothing (rule 1). A report whose claim is gone is a first report
///    again.
/// 7. A first report with nothing to count on (no keys, no target: its
///    delivery record is gone) counts nothing and makes no claim.
pub fn decide_claim(stored: Option<&ReportClaim>, report: &ReportClaim) -> Option<ClaimDecision> {
    let counts_on_nothing = |claim: &ReportClaim| claim.keys.is_empty() && claim.target.is_none();
    let first = || {
        Some(ClaimDecision {
            claim: report.clone(),
            undo: None,
            apply: Some((report.label.clone(), report.at)),
            change: Some(ReportChange::Added),
        })
    };
    let Some(stored) = stored else {
        // Rule 7.
        if counts_on_nothing(report) {
            return None;
        }
        return first();
    };
    // Rule 1.
    if report.order < stored.order {
        return None;
    }
    // Rule 6: a claim a reset emptied. The same order is the same event.
    if counts_on_nothing(stored) {
        if report.order == stored.order {
            return None;
        }
        if !counts_on_nothing(report) {
            return first();
        }
        // Nothing counted, so no `at` to keep: only the order moves.
        return Some(ClaimDecision {
            claim: ReportClaim {
                label: report.label.clone(),
                order: report.order.clone(),
                ordered_at: report.ordered_at,
                ..stored.clone()
            },
            undo: None,
            apply: None,
            change: None,
        });
    }
    // Rule 2.
    if report.label == stored.label {
        if report.order == stored.order {
            return None;
        }
        return Some(ClaimDecision {
            claim: ReportClaim {
                order: report.order.clone(),
                ordered_at: report.ordered_at,
                ..stored.clone()
            },
            undo: None,
            apply: None,
            change: None,
        });
    }
    // Rule 3, on the stored keys (rule 5).
    Some(ClaimDecision {
        claim: ReportClaim {
            label: report.label.clone(),
            order: report.order.clone(),
            at: report.at,
            ordered_at: report.ordered_at,
            ..stored.clone()
        },
        undo: Some((stored.label.clone(), stored.at)),
        apply: Some((report.label.clone(), report.at)),
        change: Some(ReportChange::Corrected),
    })
}

/// What a report changed: `None` when it was a repeat.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReportChange {
    /// First report of this message by this reporter.
    Added,
    /// The reporter changed their mind: one of the other label less.
    Corrected,
}

/// Sender reputation and correspondents (docs/spam-engine.md 5
/// reputation). Lane C.
#[async_trait]
pub trait ReputationStore: Send + Sync + 'static {
    /// Counts delivered copies, each once per organization and key however
    /// often it is presented (a retry after a temporary failure, another
    /// node, a batch sent again): a copy already recorded for that
    /// organization with that key (within the window the purge keeps) adds
    /// nothing. Its network is one key per presenting network, so a replay
    /// from another network counts for that network. In the same statement it remembers the keys,
    /// so a report of the message later uses them and nothing its header
    /// fields claim, and adds one message as of `at` to each key's
    /// counters, decayed (docs/spam-engine.md 5): an update made at `at`
    /// and a row as of `updated_at` combine as of the later of the two, in
    /// any order. Returns how many `(message, key)` were counted now.
    async fn apply_deliveries(&self, rows: &[DeliveryRecord], half_lives: HalfLives)
    -> Result<u64>;
    /// The keys `(kind, key hash)` a copy delivered to `org` had; `None`
    /// when it was not delivered there (or too long ago).
    async fn delivery_keys(&self, org: &str, copy: &[u8])
    -> Result<Option<Vec<(String, Vec<u8>)>>>;
    /// The counters of these keys in these organizations.
    async fn reputation(
        &self,
        orgs: &[String],
        keys: &[(String, Vec<u8>)],
    ) -> Result<Vec<ReputationRecord>>;
    /// Applies a report to the counters of `keys` (kind, key hash) in the
    /// report's organization, once per reporter and `report.digest` (the
    /// copy's identity: one reporter reports one copy once). A correction
    /// takes back the first label as of when it was given (decayed since),
    /// and spam and ham never go below zero.
    async fn report_reputation(
        &self,
        report: &SpamReport,
        keys: &[(String, Vec<u8>)],
        half_lives: HalfLives,
    ) -> Result<Option<ReportChange>>;
    /// Of `accounts`, those with `address` (lower case) in one of their
    /// own address books, and those that sent mail to the address whose
    /// keyed hash is `address_hash`.
    async fn spam_relations(
        &self,
        accounts: &[AccountId],
        address: &str,
        address_hash: &[u8],
        contacts: bool,
        correspondents: bool,
    ) -> Result<(Vec<AccountId>, Vec<AccountId>)>;
    /// Records that `account` sent mail to the addresses with these keyed
    /// hashes.
    async fn record_correspondents(
        &self,
        account: AccountId,
        hashes: &[Vec<u8>],
        now: i64,
    ) -> Result<()>;
    /// Every organization's counters of one key (the console's lookup).
    async fn reputation_entries(&self, kind: &str, key: &[u8]) -> Result<Vec<ReputationRecord>>;
    /// Deletes every organization's counters of one key, and removes the
    /// key from every claim counted on it in the same transaction (a later
    /// correction takes nothing back from the fresh counters); a claim left
    /// with no key stays, with its order ([`decide_claim`] rule 6). Returns
    /// how many counters.
    async fn reset_reputation(&self, kind: &str, key: &[u8]) -> Result<u64>;
    /// Deletes counters not updated since `before` whose values decayed
    /// below `negligible` at `now`, reputation claims given before `before`
    /// whose one message decayed below `negligible` (a claim lives as long
    /// as what it counted: campaign claims go with their fingerprint),
    /// correspondents not written to since `before`, and the deliveries and
    /// campaign sightings recorded before `deliveries_before` (after which
    /// a message presented again would count again). At most `limit` rows
    /// of each; a row a writer holds is skipped until the next run (a purge
    /// never waits for one). Returns how many went.
    async fn purge_reputation(
        &self,
        before: i64,
        deliveries_before: i64,
        now: i64,
        half_lives: HalfLives,
        negligible: f64,
        limit: i64,
    ) -> Result<u64>;
}

/// One key of a delivered copy (see
/// [`ReputationStore::apply_deliveries`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryRecord {
    pub org: String,
    /// A keyed hash of which sender's copy of which message it is
    /// (`rp_spam::reputation::copy_id`): another sender's copy of the same
    /// text is another delivery.
    pub copy: Vec<u8>,
    pub kind: String,
    pub key: Vec<u8>,
    pub at: i64,
}

/// Fingerprints a lookup reads: the nearest ones sharing a band.
pub const FINGERPRINT_CANDIDATES: i64 = 256;

/// One stored campaign fingerprint (docs/spam-engine.md 5 campaign). The
/// 64-bit hash is stored as a signed BIGINT, bit for bit.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FingerprintRecord {
    pub hash: i64,
    pub first_seen: i64,
    pub last_seen: i64,
    pub sightings: i64,
    /// Bottom-k sketch of the senders' keyed 32-bit hashes, ascending.
    pub senders: Vec<i64>,
    /// The latest day with unauthenticated sightings (Unix days, 0: none),
    /// and the sketch of their senders.
    pub burst_day: i64,
    pub burst: Vec<i64>,
    /// `(organization, spam, ham)` for the organizations asked about.
    pub reports: Vec<(String, i64, i64)>,
    /// Reports of every organization.
    pub all_spam: i64,
    pub all_ham: i64,
}

/// One delivered message of a campaign (see
/// [`CampaignStore::apply_sightings`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SightingRecord {
    /// A keyed hash of which sender's copy of which message it is
    /// (`rp_spam::reputation::copy_id`): a copy counts once, other
    /// senders' copies of the same text each.
    pub copy: Vec<u8>,
    /// The fingerprint it counts for.
    pub hash: i64,
    /// The sender's keyed 32-bit hash.
    pub sender: i64,
    pub authenticated: bool,
    pub at: i64,
}

/// Which fingerprints the console lists first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CampaignOrder {
    Sightings,
    Reports,
}

/// Campaign fingerprints (docs/spam-engine.md 5 campaign). Lane C.
#[async_trait]
pub trait CampaignStore: Send + Sync + 'static {
    /// Fingerprints sharing one of the four 16-bit bands of `hash`, nearest
    /// first (Hamming distance, then the hash as an unsigned number), at
    /// most `limit`, with the reports of `orgs`. Nearest first, so a flood
    /// of new fingerprints in a band cannot push a close one out.
    async fn fingerprint_candidates(
        &self,
        hash: i64,
        orgs: &[String],
        limit: i64,
    ) -> Result<Vec<FingerprintRecord>>;
    /// Counts delivered messages, each once however often it is presented
    /// (a message already recorded within the window the purge keeps adds
    /// nothing), in one statement: counts add up, sketches keep the
    /// `sketch` smallest distinct sender hashes, the burst sketch is the
    /// latest day's unauthenticated senders. Returns how many messages were
    /// counted now.
    async fn apply_sightings(&self, rows: &[SightingRecord], sketch: i64) -> Result<u64>;
    /// Applies a report to the fingerprint nearest `hash` within
    /// `max_distance` among the candidates a lookup reads (the same
    /// choice as the analyzer's), or to a new one, once per reporter and
    /// fingerprint (one reporter reports one campaign once, whatever
    /// messages of it they report); a correction goes to the fingerprint
    /// the first report went to.
    async fn report_fingerprint(
        &self,
        report: &SpamReport,
        hash: i64,
        max_distance: u32,
    ) -> Result<Option<ReportChange>>;
    /// The fingerprints with the most sightings or reports, with the
    /// reports of every organization summed.
    async fn top_fingerprints(
        &self,
        order: CampaignOrder,
        limit: i64,
    ) -> Result<Vec<FingerprintRecord>>;
    /// Deletes fingerprints last seen before `before`, with their report
    /// counts and the claims that counted them (a claim lives as long as
    /// the counts it stands for); at most `limit`; returns how many.
    async fn purge_fingerprints(&self, before: i64, limit: i64) -> Result<u64>;
}

/// The job kind of a model training.
pub const JOB_TRAIN_MODEL: &str = "train-model";

/// Where a corpus page continues: after `(created_at, digest, org key)`.
pub type CorpusCursor = (i64, Vec<u8>, String);

/// One labelled message of the model corpus. The organization and the
/// digest identify it: each organization's label of a message is its own
/// sample, and the same organization labelling it again replaces its row
/// (a correction flips that organization's label only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CorpusSample {
    /// The message digest (SHA-256 of Message-ID and body) hashed again
    /// under a key derived from the installation secret.
    pub digest: Vec<u8>,
    /// `spam` or `ham`.
    pub label: String,
    /// `user`, `admin` or `import`.
    pub source: String,
    /// The feature extractor's version and the key's id
    /// (`rp_spam::features::FeatureKey::space`).
    pub feature_space: i64,
    /// `u32` keyed hash and `f32` value pairs, little-endian.
    pub features: Vec<u8>,
    /// The row goes when the organization does.
    pub org: Option<OrgId>,
    /// The account it was learned for; the row goes when the account
    /// does.
    pub account: Option<AccountId>,
    /// When it was (last) labelled.
    pub created_at: i64,
    /// Where that label falls in the order labels were given
    /// (`rp_spam::Given::key`, 16 bytes; empty sorts first): a label
    /// replaces the stored one only if given at the same point or later
    /// (docs/spam-engine.md 8, queue rule 10).
    pub label_order: Vec<u8>,
}

impl CorpusSample {
    /// The organization part of the row's key: its id, or "" for imports.
    pub fn org_key(&self) -> String {
        self.org.map(|o| o.to_string()).unwrap_or_default()
    }

    /// The cursor that continues a page after this sample.
    pub fn cursor(&self) -> CorpusCursor {
        (self.created_at, self.digest.clone(), self.org_key())
    }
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
    pub feature_space: i64,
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
    pub feature_space: i64,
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
    /// Samples per label of this feature space.
    async fn corpus_counts(&self, feature_space: i64) -> Result<CorpusCounts>;
    /// Samples of one label and feature space, newest first, after
    /// `(created_at, digest)` when given.
    async fn corpus_page(
        &self,
        label: &str,
        feature_space: i64,
        after: Option<CorpusCursor>,
        limit: i64,
    ) -> Result<Vec<CorpusSample>>;
    /// Deletes the oldest samples of `label` beyond the newest `keep`, and
    /// samples of other feature spaces than `feature_space`.
    async fn trim_corpus(&self, label: &str, keep: i64, feature_space: i64) -> Result<u64>;
    /// Deletes samples labelled before `before`.
    async fn expire_corpus(&self, before: i64) -> Result<u64>;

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

    /// Takes the oldest queued job of kind [`JOB_TRAIN_MODEL`], or a
    /// running one whose lease ran out, for `owner` until `lease_until`.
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
    SpamEngineStore
    + BayesStore
    + ReputationStore
    + CampaignStore
    + ModelStore
    + crate::spam_classify::ClassifyStore
{
}

impl<T> SpamStore for T where
    T: SpamEngineStore
        + BayesStore
        + ReputationStore
        + CampaignStore
        + ModelStore
        + crate::spam_classify::ClassifyStore
{
}

#[cfg(test)]
mod claim_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn claim(label: &str, order: u8, keys: &[u8]) -> ReportClaim {
        ReportClaim {
            label: label.into(),
            order: vec![order],
            at: i64::from(order),
            ordered_at: i64::from(order),
            keys: keys.iter().map(|k| ("ip".to_owned(), vec![*k])).collect(),
            target: None,
        }
    }

    /// Every stored state against every incoming label and order.
    #[test]
    fn every_case() {
        let other = |label: &str| if label == "spam" { "ham" } else { "spam" };
        for incoming in ["spam", "ham"] {
            let first = decide_claim(None, &claim(incoming, 5, &[1])).unwrap();
            assert_eq!(first.claim, claim(incoming, 5, &[1]));
            assert_eq!(first.apply, Some((incoming.to_owned(), 5)));
            assert_eq!(
                (first.undo, first.change),
                (None, Some(ReportChange::Added))
            );
            for stored_label in ["spam", "ham"] {
                let stored = claim(stored_label, 5, &[1]);
                for order in [4u8, 5, 6] {
                    // The incoming report comes from another presentation.
                    let report = claim(incoming, order, &[2]);
                    let decision = decide_claim(Some(&stored), &report);
                    let case = format!("stored {stored_label}@5, incoming {incoming}@{order}");
                    if order < 5 || (order == 5 && incoming == stored_label) {
                        assert_eq!(decision, None, "{case}");
                    } else if incoming == stored_label {
                        let d = decision.unwrap();
                        // Only the order moves: the counted label keeps
                        // when it was given.
                        assert_eq!(
                            d.claim,
                            ReportClaim {
                                order: vec![order],
                                ordered_at: i64::from(order),
                                ..claim(stored_label, 5, &[1])
                            },
                            "{case}"
                        );
                        assert_eq!((d.undo, d.apply, d.change), (None, None, None), "{case}");
                    } else {
                        let d = decision.unwrap();
                        assert_eq!(
                            d.claim,
                            ReportClaim {
                                at: i64::from(order),
                                ..claim(incoming, order, &[1])
                            },
                            "{case}: the stored keys stay"
                        );
                        assert_eq!(d.undo, Some((other(incoming).to_owned(), 5)), "{case}");
                        assert_eq!(
                            d.apply,
                            Some((incoming.to_owned(), i64::from(order))),
                            "{case}"
                        );
                        assert_eq!(d.change, Some(ReportChange::Corrected), "{case}");
                    }
                }
            }
        }
    }

    /// Rules 6 and 7: a first report with nothing to count on makes no
    /// claim; a claim a reset emptied keeps its order.
    #[test]
    fn claims_without_keys() {
        assert_eq!(decide_claim(None, &claim("spam", 5, &[])), None);
        let campaign = ReportClaim {
            target: Some(7),
            ..claim("spam", 5, &[])
        };
        assert!(decide_claim(None, &campaign).is_some());
        let emptied = claim("ham", 5, &[]);
        // Older: nothing (rule 1).
        assert_eq!(decide_claim(Some(&emptied), &claim("spam", 4, &[1])), None);
        // Strictly after: a first report on its own keys.
        let d = decide_claim(Some(&emptied), &claim("spam", 6, &[1])).unwrap();
        assert_eq!(d.claim, claim("spam", 6, &[1]));
        assert_eq!(
            (d.undo, d.apply, d.change),
            (
                None,
                Some(("spam".to_owned(), 6)),
                Some(ReportChange::Added)
            )
        );
        // Review 7 F1: at the same order, the same event told again (after
        // the reset that emptied its claim): nothing, whatever it carries.
        for label in ["ham", "spam"] {
            assert_eq!(decide_claim(Some(&emptied), &claim(label, 5, &[1])), None);
        }
        // Without keys of its own: only the order and the label move.
        assert_eq!(decide_claim(Some(&emptied), &claim("ham", 5, &[])), None);
        let d = decide_claim(Some(&emptied), &claim("spam", 6, &[])).unwrap();
        assert_eq!(
            d.claim,
            ReportClaim {
                at: 5,
                ..claim("spam", 6, &[])
            }
        );
        assert_eq!((d.undo, d.apply, d.change), (None, None, None));
        // A correction without keys of its own acts on the stored ones.
        let d = decide_claim(Some(&claim("spam", 5, &[1])), &claim("ham", 6, &[])).unwrap();
        assert_eq!(d.claim.keys, claim("ham", 6, &[1]).keys);
        assert_eq!(d.change, Some(ReportChange::Corrected));
    }

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) % n
        }
    }

    /// What a reporter's labels of a copy must have counted, from the
    /// labels alone (not from [`decide_claim`]): the label given latest
    /// (by order) among those told, counted on the keys of the first one
    /// told with keys, or of a later one with keys once a reset left none.
    /// A copy first told without keys has nothing counted.
    #[derive(Clone, Debug)]
    struct Expected {
        latest: (Vec<u8>, String, i64),
        keys: Vec<(String, Vec<u8>)>,
    }

    /// Several reporters label several copies, each presented from several
    /// networks: labels given in any order and told late (by at most
    /// `LATE` steps), told again (the same event), without keys (the
    /// delivery record is gone), keys reset, and purges of claims whose
    /// latest label is older than `WINDOW` steps (with what they counted,
    /// as it has decayed by then). After every step the claims and counters
    /// must be what the labels alone say ([`Expected`]); and every report
    /// with keys given after every label told before for its copy must be
    /// counted (liveness, from the model's own history).
    #[test]
    fn counters_follow_the_labels() {
        const LATE: i64 = 10;
        const WINDOW: i64 = 40;
        let seeds: u64 = std::env::var("RP_MODEL_SEEDS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(300);
        for seed in 0..seeds {
            let mut rng = Rng(seed);
            let mut claims: BTreeMap<(u64, u64), ReportClaim> = BTreeMap::new();
            let mut counters: BTreeMap<(String, Vec<u8>), (i64, i64)> = BTreeMap::new();
            let mut expected: BTreeMap<(u64, u64), Expected> = BTreeMap::new();
            // Every report told: (reporter, copy), the claim it was.
            let mut told: Vec<((u64, u64), ReportClaim)> = Vec::new();
            let mut trace = Vec::new();
            let mut seq = 0u16;
            for step in 0..300i64 {
                let now = 100 + step;
                let fail = |what: String, trace: &[String]| -> ! {
                    panic!("seed {seed}, step {step}: {what}\n{trace:#?}")
                };
                match rng.below(14) {
                    // A reset of a key: it leaves every claim, its counters
                    // go.
                    0 => {
                        let key = if rng.below(2) == 0 {
                            ("address".to_owned(), vec![rng.below(3) as u8])
                        } else {
                            (
                                "ip".to_owned(),
                                vec![100 + rng.below(3) as u8 * 10 + rng.below(3) as u8],
                            )
                        };
                        trace.push(format!("reset {key:?}"));
                        for c in claims.values_mut() {
                            c.keys.retain(|k| *k != key);
                        }
                        counters.remove(&key);
                        for e in expected.values_mut() {
                            e.keys.retain(|k| *k != key);
                        }
                        continue;
                    }
                    // The daily purge: claims whose latest label is older
                    // than the window go, with what they counted (decayed
                    // to nothing by then).
                    1 => {
                        let before = now - WINDOW;
                        trace.push(format!("purge before {before}"));
                        claims.retain(|_, c| {
                            let spent = c.at < before && c.ordered_at < before;
                            if spent {
                                for k in &c.keys {
                                    let n = counters.entry(k.clone()).or_default();
                                    if c.label == "spam" {
                                        n.0 -= 1;
                                    } else {
                                        n.1 -= 1;
                                    }
                                }
                            }
                            !spent
                        });
                        expected.retain(|_, e| e.latest.2 >= before);
                        continue;
                    }
                    _ => {}
                }
                // A report: a new one, or one told before told again (not
                // later than LATE after it was given).
                let retold: Vec<&((u64, u64), ReportClaim)> =
                    told.iter().filter(|(_, r)| r.at >= now - LATE).collect();
                let (key, report) = if !retold.is_empty() && rng.below(5) == 0 {
                    retold[rng.below(retold.len() as u64) as usize].clone()
                } else {
                    let reporter = rng.below(3);
                    let copy = rng.below(3);
                    let network = rng.below(3) as u8;
                    let keys = if rng.below(5) == 0 {
                        Vec::new()
                    } else {
                        vec![
                            ("address".to_owned(), vec![copy as u8]),
                            ("ip".to_owned(), vec![100 + copy as u8 * 10 + network]),
                        ]
                    };
                    // Mostly the same label as before, so repeats run long.
                    let label = if rng.below(3) == 0 { "ham" } else { "spam" };
                    let at = now - rng.below(LATE as u64 + 1) as i64;
                    seq += 1;
                    let mut order = (at as u16).to_be_bytes().to_vec();
                    order.extend(seq.to_be_bytes());
                    let report = ReportClaim {
                        label: label.into(),
                        order,
                        at,
                        ordered_at: at,
                        keys,
                        target: None,
                    };
                    ((reporter, copy), report)
                };
                trace.push(format!(
                    "{key:?} {} order {:?} keys {:?}",
                    report.label, report.order, report.keys
                ));
                // Liveness, from the history alone.
                let newest = !report.keys.is_empty()
                    && told
                        .iter()
                        .filter(|(k, _)| *k == key)
                        .all(|(_, r)| r.order < report.order);
                told.push((key, report.clone()));
                // The implementation.
                if let Some(d) = decide_claim(claims.get(&key), &report) {
                    let mut change = |label: &str, by: i64| {
                        for k in &d.claim.keys {
                            let c = counters.entry(k.clone()).or_default();
                            if label == "spam" {
                                c.0 += by;
                            } else {
                                c.1 += by;
                            }
                        }
                    };
                    if let Some((label, _)) = &d.undo {
                        change(label, -1);
                    }
                    if let Some((label, _)) = &d.apply {
                        change(label, 1);
                    }
                    claims.insert(key, d.claim);
                }
                // What the labels say.
                let entry = (report.order.clone(), report.label.clone(), report.at);
                match expected.get_mut(&key) {
                    None if report.keys.is_empty() => {}
                    None => {
                        expected.insert(
                            key,
                            Expected {
                                latest: entry,
                                keys: report.keys.clone(),
                            },
                        );
                    }
                    Some(e) if report.order > e.latest.0 => {
                        if e.keys.is_empty() {
                            e.keys = report.keys.clone();
                        }
                        e.latest = entry;
                    }
                    Some(_) => {}
                }
                if newest {
                    match claims.get(&key) {
                        Some(c) if c.label == report.label && !c.keys.is_empty() => {}
                        other => fail(
                            format!("the newest report with keys was not counted: {other:?}"),
                            &trace,
                        ),
                    }
                }
                // Claims and counters are what the labels say.
                for (k, e) in &expected {
                    match claims.get(k) {
                        Some(c) if c.label == e.latest.1 && c.keys == e.keys => {}
                        other => fail(
                            format!("claim {k:?} is {other:?}, the labels say {e:?}"),
                            &trace,
                        ),
                    }
                }
                if let Some(k) = claims.keys().find(|k| !expected.contains_key(k)) {
                    fail(format!("claim {k:?} stands for no label"), &trace);
                }
                let mut want: BTreeMap<(String, Vec<u8>), (i64, i64)> = BTreeMap::new();
                for e in expected.values() {
                    for k in &e.keys {
                        let n = want.entry(k.clone()).or_default();
                        if e.latest.1 == "spam" {
                            n.0 += 1;
                        } else {
                            n.1 += 1;
                        }
                    }
                }
                counters.retain(|_, v| *v != (0, 0));
                if counters != want {
                    fail(
                        format!("counters {counters:?}, the labels say {want:?}"),
                        &trace,
                    );
                }
            }
        }
    }
}
