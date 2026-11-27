//! Metadata storage contract.
//!
//! `Store` is a domain-level trait, not a SQL abstraction: each backend owns
//! its connection handling and migrations. The SQL that both can share lives
//! in [`define_sql_ops`], so change tracking cannot drift between them.
//!
//! Only `rm-mail` may call the mutating methods.

pub mod conformance;
mod sql_ops;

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

/// A message handed to the outbound queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewQueuedMessage {
    pub id: String,
    pub org_id: OrgId,
    /// The account that submitted it, which receives its DSNs.
    pub account_id: AccountId,
    pub blob_hash: BlobHash,
    pub size: u64,
    /// The envelope sender; never empty for submitted mail.
    pub mail_from: String,
    pub created_at: i64,
    /// After this, recipients still pending fail for good.
    pub expires_at: i64,
    /// `(address, domain)` pairs, all due at `created_at`. The domain is
    /// what delivery routes on, lowercased.
    pub recipients: Vec<(String, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedMessage {
    pub id: String,
    pub org_id: OrgId,
    pub account_id: AccountId,
    pub blob_hash: BlobHash,
    pub size: u64,
    pub mail_from: String,
    pub created_at: i64,
    pub expires_at: i64,
    /// Set once no recipient is pending; the blob reference is released then.
    pub done_at: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RcptStatus {
    Pending,
    Delivered,
    Failed,
}

impl RcptStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Delivered => "delivered",
            Self::Failed => "failed",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "delivered" => Some(Self::Delivered),
            "failed" => Some(Self::Failed),
            _ => None,
        }
    }
}

/// One recipient of a queued message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueuedRcpt {
    pub message_id: String,
    pub rcpt: String,
    pub domain: String,
    pub status: RcptStatus,
    /// Attempts that finished, successful or not.
    pub attempts: u32,
    /// When the recipient is next due. While leased this is the lease end,
    /// so a lease that runs out makes the recipient due again by itself.
    pub next_attempt_at: i64,
    pub lease_owner: Option<String>,
    pub lease_expires_at: Option<i64>,
    pub last_reply: Option<String>,
    /// A delay DSN was sent for this recipient.
    pub delay_notified: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryResult {
    Delivered,
    Deferred { next_attempt_at: i64 },
    Failed,
}

/// The outcome of one delivery attempt for one recipient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryUpdate {
    pub message_id: String,
    pub rcpt: String,
    pub result: DeliveryResult,
    /// The remote reply or our own reason, kept as `last_reply` and traced.
    pub reply: String,
    pub now: i64,
    /// Marks that a delay DSN went out. Never cleared once set.
    pub delay_notified: bool,
}

/// One line of the message trace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryEvent {
    pub message_id: String,
    /// Empty for events about the whole message.
    pub rcpt: String,
    pub at: i64,
    /// `queued`, `delivered`, `deferred`, `failed`, `dsn` and so on.
    pub kind: String,
    pub detail: String,
}

/// A DKIM signing key. `private_key` is opaque to the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimKeyRecord {
    pub domain: String,
    pub algorithm: String,
    pub selector: String,
    pub private_key: String,
    pub created_at: i64,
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

    /// Adds a message to the outbound queue with every recipient pending,
    /// takes a reference on its blob and traces a `queued` event per
    /// recipient, all in one transaction.
    async fn enqueue(&self, message: NewQueuedMessage) -> Result<()>;
    /// Leases up to `limit` due recipients to `lease_owner` until
    /// `lease_until`. A recipient is due when it is pending and its next
    /// attempt, or the end of an abandoned lease, is at or before `now`. Two
    /// concurrent callers never get the same recipient.
    async fn claim_deliveries(
        &self,
        lease_owner: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> Result<Vec<QueuedRcpt>>;
    /// Records an attempt's outcome if `lease_owner` still holds the lease,
    /// and returns whether it did. When the message's last pending recipient
    /// finishes, the message is marked done and its blob reference released.
    async fn finish_delivery(&self, lease_owner: &str, update: DeliveryUpdate) -> Result<bool>;
    async fn queued_message(&self, id: &str) -> Result<Option<QueuedMessage>>;
    async fn queued_recipients(&self, message_id: &str) -> Result<Vec<QueuedRcpt>>;
    async fn add_delivery_event(&self, event: DeliveryEvent) -> Result<()>;
    /// The message trace, oldest first.
    async fn delivery_events(&self, message_id: &str) -> Result<Vec<DeliveryEvent>>;
    /// Deletes messages that finished before `before`, with their
    /// recipients and trace, and returns how many.
    async fn purge_queue(&self, before: i64) -> Result<u64>;
    async fn dkim_keys(&self, domain: &str) -> Result<Vec<DkimKeyRecord>>;
    /// Stores a key unless the domain already has one for that algorithm,
    /// in which case the existing key wins: nodes racing to create the first
    /// key all end up using the same one.
    async fn add_dkim_key(&self, key: DkimKeyRecord) -> Result<()>;

    async fn blob_refs(&self, org: OrgId, hash: &BlobHash) -> Result<i64>;
}
