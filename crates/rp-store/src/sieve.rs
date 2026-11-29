//! Mail filter storage (docs/sieve.md, sections 2 and 3.2). A trait of its
//! own so filter code never touches the mail trait. Only `rp-mail` may call
//! it: validation, policy and Sieve itself live there, and the store only
//! enforces what must hold under concurrency (one active script, unique
//! names, the script count, reply-record claims, daily caps, run leases),
//! inside the change's transaction.
//!
//! Script, out-of-office and run changes reserve from the account's
//! `change_seq`, which takes the account row lock, so they are serialised
//! per account and commit in sequence order.

use crate::{Delivered, NewEmail, NewQueuedMessage, StoreError};
use async_trait::async_trait;
use rp_core::{AccountId, MailboxId, Seq};
use thiserror::Error;

/// A script's id, from the account's change sequence (JMAP `F<n>`).
pub type ScriptId = i64;
/// A run's id, from the account's change sequence (JMAP `R<n>`).
pub type RunId = i64;

/// `change_log` kinds.
pub const KIND_SIEVE_SCRIPT: &str = "sieve_script";
pub const KIND_VACATION_RESPONSE: &str = "vacation_response";
pub const KIND_SIEVE_RUN: &str = "sieve_run";

pub const REDIRECT_ANY: &str = "any";
pub const REDIRECT_LOCAL: &str = "local";
pub const REDIRECT_OFF: &str = "off";

pub const RUN_QUEUED: &str = "queued";
pub const RUN_RUNNING: &str = "running";
pub const RUN_DONE: &str = "done";
pub const RUN_FAILED: &str = "failed";
pub const RUN_CANCELLED: &str = "cancelled";

/// Reply records kept per account (docs/sieve.md 2.5); older ones go.
pub const MAX_REPLY_RECORDS: i64 = 10_000;

/// Why the store refused a filter change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SieveRefusal {
    /// Another script of the account has this name.
    NameTaken { existing: ScriptId },
    /// The account already has the most scripts it may have.
    TooManyScripts,
    /// The active script cannot be deleted.
    IsActive,
    /// The script or run does not exist.
    NotFound,
    /// A run is already queued or running for the account.
    RunBusy,
}

#[derive(Debug, Error)]
pub enum SieveStoreError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("refused: {0:?}")]
    Refused(SieveRefusal),
}

pub type SieveResult<T> = std::result::Result<T, SieveStoreError>;

/// A script without its content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptMetaRecord {
    pub id: ScriptId,
    pub name: String,
    pub size: u64,
    pub is_active: bool,
    /// The sequence of the last content change: with `id`, the blob id.
    pub modseq: Seq,
    pub created_at: i64,
    pub updated_at: i64,
    pub error_count: u64,
    pub last_error: Option<String>,
    pub last_error_at: Option<i64>,
    pub last_notice_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptRecord {
    pub meta: ScriptMetaRecord,
    pub content: String,
}

/// Creates a script (`id: None`) or changes one. `None` leaves a part
/// alone. A new script without a name is called `script-<id>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptWrite {
    pub id: Option<ScriptId>,
    pub name: Option<String>,
    /// Already normalised and checked; its size is its length in octets.
    pub content: Option<String>,
    /// Makes it the active script in the same transaction.
    pub activate: bool,
    /// Checked for new scripts only.
    pub max_scripts: u32,
    pub now: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptWritten {
    pub meta: ScriptMetaRecord,
    /// Scripts whose `is_active` changed, this one included.
    pub activation_changed: Vec<ScriptId>,
}

/// An administrator's pause of an account's filters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuspensionRecord {
    pub by: Option<String>,
    pub at: i64,
    pub reason: Option<String>,
}

/// The server's filter settings (`sieve_settings`, one row).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SieveSettingsRecord {
    pub revision: i64,
    pub enabled: bool,
    pub managesieve: bool,
    pub max_script_bytes: u64,
    pub max_scripts: u32,
    /// [`REDIRECT_ANY`], [`REDIRECT_LOCAL`] or [`REDIRECT_OFF`].
    pub redirect: String,
    pub max_redirects_per_message: u32,
    pub max_redirects_per_day: u32,
    pub vacation: bool,
    pub updated_at: i64,
}

/// One domain's overrides; `None` uses the server value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DomainSieveRecord {
    pub enabled: Option<bool>,
    pub redirect: Option<String>,
    pub max_redirects_per_day: Option<u32>,
    pub vacation: Option<bool>,
    pub updated_at: i64,
}

/// The JMAP `VacationResponse` of an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VacationRecord {
    pub is_enabled: bool,
    pub from_date: Option<i64>,
    pub to_date: Option<i64>,
    pub subject: Option<String>,
    pub text_body: Option<String>,
    pub interval_days: u32,
    /// 0 when the account never saved one.
    pub modseq: Seq,
    pub updated_at: i64,
}

impl Default for VacationRecord {
    fn default() -> Self {
        Self {
            is_enabled: false,
            from_date: None,
            to_date: None,
            subject: None,
            text_body: None,
            interval_days: 7,
            modseq: 0,
            updated_at: 0,
        }
    }
}

/// Everything delivery needs to read about an account, in one round.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SieveDeliveryContext {
    pub settings: SieveSettingsRecord,
    /// The overrides of the domain of the account's login.
    pub domain: Option<DomainSieveRecord>,
    pub suspension: Option<SuspensionRecord>,
    pub active: Option<ScriptRecord>,
    pub vacation: VacationRecord,
    /// Every address of the account, lowercase, the login first.
    pub addresses: Vec<String>,
}

/// An automatic reply's claim on `sieve_vacation_sent` (docs/sieve.md
/// 2.7): it succeeds only if no unexpired record exists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplyClaim {
    /// Hex SHA-256 of the response identity.
    pub tracking_key: String,
    /// Lowercase.
    pub recipient: String,
    pub expires_at: i64,
}

/// A runtime error to record on the script that caused it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptErrorRecord {
    pub script: ScriptId,
    /// The script version the error belongs to; nothing is recorded if
    /// the content changed since.
    pub modseq: Seq,
    /// `line L, column C: …`.
    pub message: String,
}

/// One recipient's delivery, written in one transaction.
#[derive(Clone, Debug)]
pub struct NewDelivery {
    pub account_id: AccountId,
    pub now: i64,
    /// Every stored copy. Empty for a discard.
    pub emails: Vec<NewEmail>,
    /// The redirected copy (all targets), counted against the daily cap.
    pub redirect: Option<NewQueuedMessage>,
    /// How many redirect targets `redirect` carries.
    pub redirect_count: u32,
    /// Stored instead when the daily cap stops the redirect and nothing
    /// else would keep the message (docs/sieve.md 3.5: it is kept).
    pub redirect_fallback: Option<NewEmail>,
    pub max_redirects_per_day: u32,
    /// The automatic reply and its claim, counted against the daily cap.
    pub reply: Option<(NewQueuedMessage, ReplyClaim)>,
    pub max_replies_per_day: u32,
    /// Notices queued without a claim (the DSN or MDN of section 3.7).
    pub notices: Vec<NewQueuedMessage>,
    pub script_error: Option<ScriptErrorRecord>,
}

/// Why an automatic reply was not queued by the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplyWritten {
    /// None was asked for.
    None,
    Queued,
    /// The sender was answered within the interval (`recent`).
    Recent,
    /// The daily cap is reached (`limit`).
    Limit,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryWritten {
    /// One per email of [`NewDelivery::emails`], in order, then the
    /// redirect fallback if it was stored.
    pub delivered: Vec<Delivered>,
    /// `false` when a redirect was asked for and the daily cap stopped it.
    pub redirect_queued: bool,
    pub reply: ReplyWritten,
    /// The script's error count after this delivery, when one was recorded.
    pub error_count: Option<u64>,
}

/// A "run on a folder" job.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunRecord {
    pub id: RunId,
    pub mailbox_id: MailboxId,
    pub name: String,
    pub script: String,
    pub state: String,
    pub total: u64,
    pub processed: u64,
    pub matched: u64,
    pub cursor_uid: u32,
    pub error: Option<String>,
    pub created_at: i64,
    pub finished_at: Option<i64>,
    pub modseq: Seq,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewRun {
    pub mailbox_id: MailboxId,
    pub name: String,
    pub script: String,
    pub now: i64,
}

/// A leased run, for the worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedRun {
    pub account_id: AccountId,
    pub run: RunRecord,
}

/// A batch of a run's work. The write only happens while `owner` holds
/// the lease and the run was not cancelled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunProgress {
    pub state: String,
    pub total: u64,
    pub processed: u64,
    pub matched: u64,
    pub cursor_uid: u32,
    pub error: Option<String>,
    pub finished_at: Option<i64>,
    pub lease_until: i64,
    /// Log a `sieve_run` change (at most every few seconds, and at the end).
    pub log: bool,
}

#[async_trait]
pub trait SieveStore: Send + Sync + 'static {
    // --- scripts -----------------------------------------------------------
    /// Oldest first, with their content (scripts are small, and whether
    /// one is generated depends on it).
    async fn sieve_scripts(&self, account: AccountId) -> SieveResult<Vec<ScriptRecord>>;
    async fn sieve_script(
        &self,
        account: AccountId,
        id: ScriptId,
    ) -> SieveResult<Option<ScriptRecord>>;
    async fn sieve_script_by_name(
        &self,
        account: AccountId,
        name: &str,
    ) -> SieveResult<Option<ScriptRecord>>;
    /// Refusals: `NameTaken`, `TooManyScripts` (creation only), `NotFound`.
    async fn put_sieve_script(
        &self,
        account: AccountId,
        write: ScriptWrite,
    ) -> SieveResult<ScriptWritten>;
    /// Refusals: `IsActive`, `NotFound`.
    async fn delete_sieve_script(&self, account: AccountId, id: ScriptId) -> SieveResult<()>;
    /// Makes `id` the active script, or none; returns the scripts whose
    /// `is_active` changed. Refusal: `NotFound`.
    async fn activate_sieve_script(
        &self,
        account: AccountId,
        id: Option<ScriptId>,
        now: i64,
    ) -> SieveResult<Vec<ScriptId>>;
    /// The account's state for `kind`, as `Store::state`.
    async fn sieve_state(&self, account: AccountId, kind: &str) -> SieveResult<Seq>;

    // --- the account -------------------------------------------------------
    async fn sieve_suspension(&self, account: AccountId) -> SieveResult<Option<SuspensionRecord>>;
    /// `None` resumes. Logs a `sieve_script` change.
    async fn set_sieve_suspension(
        &self,
        account: AccountId,
        suspension: Option<SuspensionRecord>,
    ) -> SieveResult<()>;

    // --- settings ----------------------------------------------------------
    async fn sieve_settings(&self) -> SieveResult<SieveSettingsRecord>;
    /// Writes every field but `revision`, which grows by one.
    async fn update_sieve_settings(
        &self,
        settings: SieveSettingsRecord,
    ) -> SieveResult<SieveSettingsRecord>;
    async fn domain_sieve_settings(&self, domain: &str) -> SieveResult<Option<DomainSieveRecord>>;
    /// `NotFound` when the domain does not exist. Moves the server revision.
    async fn set_domain_sieve_settings(
        &self,
        domain: &str,
        record: DomainSieveRecord,
    ) -> SieveResult<()>;

    // --- out of office -----------------------------------------------------
    /// The default record when none was saved.
    async fn vacation_response(&self, account: AccountId) -> SieveResult<VacationRecord>;
    /// Writes everything but `modseq`, which becomes the change's sequence.
    async fn set_vacation_response(
        &self,
        account: AccountId,
        record: VacationRecord,
    ) -> SieveResult<VacationRecord>;

    // --- delivery ----------------------------------------------------------
    /// `NotFound` for an unknown account.
    async fn sieve_delivery_context(&self, account: AccountId)
    -> SieveResult<SieveDeliveryContext>;
    /// Writes one recipient's delivery in one transaction (docs/sieve.md
    /// 3.2): the emails, then the redirect if the daily cap allows it, then
    /// the reply if its claim succeeds and the cap allows it, the notices
    /// and the script error. A failed claim or cap drops only that part.
    async fn deliver_planned(&self, delivery: NewDelivery) -> SieveResult<DeliveryWritten>;
    /// Stores the error notice in one transaction with its once-a-day
    /// claim on the script, and says whether it did.
    async fn store_sieve_notice(
        &self,
        script: ScriptId,
        email: NewEmail,
        now: i64,
    ) -> SieveResult<Option<Delivered>>;

    // --- runs --------------------------------------------------------------
    /// Refusal: `RunBusy`.
    async fn create_sieve_run(&self, account: AccountId, run: NewRun) -> SieveResult<RunRecord>;
    /// Runs created at or after `since`, newest first.
    async fn sieve_runs(&self, account: AccountId, since: i64) -> SieveResult<Vec<RunRecord>>;
    async fn sieve_run(&self, account: AccountId, id: RunId) -> SieveResult<Option<RunRecord>>;
    /// Cancels a queued or running run, or deletes a finished one; false
    /// when there is no such run.
    async fn cancel_sieve_run(&self, account: AccountId, id: RunId, now: i64) -> SieveResult<bool>;
    /// Leases one due run (queued, or running with an expired lease).
    async fn claim_sieve_run(
        &self,
        owner: &str,
        now: i64,
        until: i64,
    ) -> SieveResult<Option<ClaimedRun>>;
    /// Records a batch; false when the lease was lost or the run cancelled.
    async fn record_sieve_run(
        &self,
        account: AccountId,
        id: RunId,
        owner: &str,
        progress: RunProgress,
    ) -> SieveResult<bool>;

    // --- upkeep ------------------------------------------------------------
    /// Deletes expired reply records, counters older than yesterday, and
    /// runs that finished before `runs_before`. Returns how many rows went.
    async fn purge_sieve(&self, now: i64, runs_before: i64) -> SieveResult<u64>;
}
