//! Metadata storage contract.
//!
//! `Store` is a domain-level trait, not a SQL abstraction: each backend owns
//! its connection handling and migrations. The SQL that both can share lives
//! in [`define_sql_ops`], so change tracking cannot drift between them.
//!
//! Only `rm-mail` may call the mutating methods.

mod compose;
pub mod conformance;
mod sql_ops;

pub use compose::{IdentityRecord, NewSubmission, NewUpload, Submission, Upload};

use async_trait::async_trait;
use rm_core::{AccountId, BlobHash, EmailId, MailboxId, OrgId, Seq, Uid};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("not found: {0}")]
    NotFound(&'static str),
    #[error("already exists: {0}")]
    Conflict(&'static str),
    #[error("backend error: {0}")]
    Backend(String),
}

pub type Result<T> = std::result::Result<T, StoreError>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub id: AccountId,
    pub org_id: OrgId,
    pub login: String,
    pub display_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mailbox {
    pub id: MailboxId,
    pub name: String,
    pub role: Option<String>,
    pub uidvalidity: u32,
    pub uid_next: Uid,
    pub highest_modseq: Seq,
    pub total: u32,
    pub unseen: u32,
}

/// One message as seen through one mailbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MessageRow {
    pub uid: Uid,
    pub email_id: EmailId,
    pub modseq: Seq,
    pub sys_flags: i64,
    pub deleted: bool,
    pub internal_date: i64,
    pub size: u64,
    pub blob_hash: BlobHash,
}

/// One email, independent of the mailboxes that hold it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailRecord {
    pub id: EmailId,
    pub blob_hash: BlobHash,
    pub size: u64,
    pub internal_date: i64,
    pub sys_flags: i64,
    /// Every mailbox holding the email, by mailbox id.
    pub mailboxes: Vec<InMailbox>,
}

/// Where an email sits in one mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InMailbox {
    pub mailbox_id: MailboxId,
    pub uid: Uid,
    pub deleted: bool,
}

#[derive(Clone, Debug)]
pub struct NewEmail {
    pub org_id: OrgId,
    pub account_id: AccountId,
    pub mailbox_id: MailboxId,
    pub blob_hash: BlobHash,
    pub size: u64,
    pub internal_date: i64,
    pub sys_flags: i64,
    /// Opaque to the store: cached envelope and structure from `rm-mime`.
    pub meta: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivered {
    pub email_id: EmailId,
    pub uid: Uid,
    pub modseq: Seq,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlagOp {
    Add,
    Remove,
    Replace,
}

#[derive(Clone, Copy, Debug)]
pub struct FlagChange {
    pub op: FlagOp,
    pub sys_flags: i64,
    pub deleted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub seq: Seq,
    pub kind: String,
    pub object_id: i64,
    pub op: String,
}

/// How stale a web session's `last_seen_at` may get before a lookup
/// rewrites it. Idle expiry is measured in hours, so a minute of slack costs
/// nothing and saves a write per request.
pub const WEB_SESSION_TOUCH_SECS: i64 = 60;

#[async_trait]
pub trait Store: Send + Sync + 'static {
    async fn create_org(&self, name: &str) -> Result<OrgId>;
    async fn add_domain(&self, org: OrgId, domain: &str) -> Result<()>;
    async fn domain_exists(&self, domain: &str) -> Result<bool>;
    async fn org_of_domain(&self, domain: &str) -> Result<Option<OrgId>>;

    /// Creates the account with its default mailboxes and primary address.
    async fn create_account(
        &self,
        org: OrgId,
        address: &str,
        display_name: &str,
    ) -> Result<Account>;
    async fn add_address(&self, account: AccountId, address: &str) -> Result<()>;
    async fn account_by_login(&self, login: &str) -> Result<Option<Account>>;
    async fn account_by_address(&self, address: &str) -> Result<Option<Account>>;

    async fn set_credential(&self, account: AccountId, kind: &str, secret: &str) -> Result<()>;
    async fn credential(&self, account: AccountId, kind: &str) -> Result<Option<String>>;
    /// Stores a web login session under the hash of its token, never the
    /// token itself. Times are Unix seconds.
    async fn create_web_session(
        &self,
        token_hash: &str,
        account: AccountId,
        now: i64,
        expires_at: i64,
    ) -> Result<()>;
    /// Returns the session's account if `now` is before its absolute expiry
    /// and it was last used after `idle_cutoff`, and records the use. The
    /// use is written at most every [`WEB_SESSION_TOUCH_SECS`], so ordinary
    /// requests stay reads.
    async fn web_session(
        &self,
        token_hash: &str,
        now: i64,
        idle_cutoff: i64,
    ) -> Result<Option<Account>>;
    /// Deletes one session. Unknown hashes are not an error.
    async fn delete_web_session(&self, token_hash: &str) -> Result<()>;
    /// Deletes sessions past either expiry and returns how many.
    async fn delete_expired_web_sessions(&self, now: i64, idle_cutoff: i64) -> Result<u64>;

    async fn mailboxes(&self, account: AccountId) -> Result<Vec<Mailbox>>;
    async fn mailbox_by_name(&self, account: AccountId, name: &str) -> Result<Option<Mailbox>>;
    async fn messages(&self, account: AccountId, mailbox: MailboxId) -> Result<Vec<MessageRow>>;
    async fn email_meta(&self, account: AccountId, email: EmailId) -> Result<String>;
    async fn email(&self, account: AccountId, email: EmailId) -> Result<Option<EmailRecord>>;
    /// The last change sequence logged for `kind` (`"mailbox"`, `"email"`),
    /// or 0 if nothing was ever logged.
    async fn state(&self, account: AccountId, kind: &str) -> Result<Seq>;

    async fn deliver(&self, email: NewEmail) -> Result<Delivered>;
    /// Applies `change` to `uids` and returns the rows that actually changed.
    async fn store_flags(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
        change: FlagChange,
    ) -> Result<Vec<MessageRow>>;
    /// Removes messages marked `\Deleted`, restricted to `only` if given.
    /// Returns the expunged UIDs in ascending order.
    async fn expunge(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        only: Option<Vec<Uid>>,
    ) -> Result<Vec<Uid>>;

    async fn changes_since(
        &self,
        account: AccountId,
        after: Seq,
        limit: i64,
    ) -> Result<Vec<Change>>;
    async fn blob_refs(&self, org: OrgId, hash: &BlobHash) -> Result<i64>;

    /// Every address of the account with its saved identity settings, or
    /// the defaults for addresses that have none.
    async fn identities(&self, account: AccountId) -> Result<Vec<IdentityRecord>>;
    /// Saves the settings of one of the account's addresses; `NotFound` if
    /// the address is not the account's. Logs an `"identity"` change.
    async fn set_identity(&self, account: AccountId, identity: IdentityRecord) -> Result<()>;
    /// Records an upload, or renews it if the account uploaded the same
    /// bytes before. Bytes marked for collection are unmarked.
    async fn create_upload(&self, upload: NewUpload) -> Result<()>;
    /// The upload, unless it expired at `now` without an email built from it.
    async fn upload(&self, account: AccountId, hash: &BlobHash, now: i64)
    -> Result<Option<Upload>>;
    /// Notes that `email` was built from the upload, which keeps it while
    /// that email exists.
    async fn reference_upload(
        &self,
        account: AccountId,
        hash: &BlobHash,
        email: EmailId,
    ) -> Result<()>;
    /// Deletes uploads that expired at `now` and are not kept by an email,
    /// marks bytes nothing else uses for collection, and returns how many
    /// uploads went.
    async fn delete_expired_uploads(&self, now: i64) -> Result<u64>;
    /// Stores a submission and returns its id, from the account's change
    /// sequence. Logs a `"submission"` change.
    async fn create_submission(&self, submission: NewSubmission) -> Result<Seq>;
    async fn submission(&self, account: AccountId, id: Seq) -> Result<Option<Submission>>;
    /// All of the account's submissions, oldest first.
    async fn submissions(&self, account: AccountId) -> Result<Vec<Submission>>;
}
