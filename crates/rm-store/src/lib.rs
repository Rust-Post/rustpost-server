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
    /// The change breaks a rule of the mail model; see [`Refusal`].
    #[error("refused: {0:?}")]
    Refused(Refusal),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// Why the store refused a change. These are the caller's mistakes, not
/// failures, and each protocol reports them in its own terms. The rules are
/// checked inside the change's transaction, so concurrent requests cannot
/// slip past them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A sibling already has this name, or it would clash with INBOX.
    NameTaken,
    /// Empty, or contains the hierarchy delimiter or a control character.
    InvalidName,
    /// Mailboxes with a role cannot be renamed, moved or destroyed.
    RoleMailbox,
    HasChild,
    HasEmail,
    /// A mailbox cannot move under itself or one of its descendants.
    ParentCycle,
    /// A mailbox named by the change does not exist.
    NoMailbox,
    /// Every email must stay in at least one mailbox.
    NoMailboxes,
    /// More than [`MAX_KEYWORDS`] user keywords on one email.
    TooManyKeywords,
}

/// The hierarchy delimiter. `mailbox.name` is the full path joined with it,
/// which is the IMAP name; JMAP shows only the last segment.
pub const DELIMITER: char = '/';

/// User keywords per email, not counting the four system ones (RFC 8621
/// lets the server choose a limit).
pub const MAX_KEYWORDS: usize = 30;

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
    pub parent_id: Option<MailboxId>,
    /// The full path, `/`-joined: the IMAP name.
    pub name: String,
    pub role: Option<String>,
    pub uidvalidity: u32,
    pub uid_next: Uid,
    pub highest_modseq: Seq,
    pub total: u32,
    pub unseen: u32,
    pub subscribed: bool,
}

impl Mailbox {
    /// The last segment of the path: the JMAP name.
    pub fn leaf(&self) -> &str {
        self.name
            .rsplit_once(DELIMITER)
            .map_or(self.name.as_str(), |(_, leaf)| leaf)
    }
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
    /// User keywords, lowercase and sorted. System flags are in `sys_flags`.
    pub keywords: Vec<String>,
}

/// One email, independent of the mailboxes that hold it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailRecord {
    pub id: EmailId,
    pub blob_hash: BlobHash,
    pub size: u64,
    pub internal_date: i64,
    pub sys_flags: i64,
    /// User keywords, lowercase and sorted.
    pub keywords: Vec<String>,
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

/// A flag change that also carries user keywords, as IMAP STORE does.
/// `Replace` replaces the keywords too.
#[derive(Clone, Debug)]
pub struct FlagUpdate {
    pub op: FlagOp,
    pub sys_flags: i64,
    pub deleted: bool,
    /// Lowercase and valid; see `rm_mail::keyword`.
    pub keywords: Vec<String>,
}

/// Everything an email's keywords can say: system flags plus user keywords.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeywordSet {
    pub sys_flags: i64,
    pub keywords: Vec<String>,
}

/// A change to one email as a whole, as JMAP `Email/set` makes it. `None`
/// leaves that part alone.
#[derive(Clone, Debug, Default)]
pub struct EmailChange {
    pub keywords: Option<KeywordSet>,
    /// The complete new set of mailboxes.
    pub mailboxes: Option<Vec<MailboxId>>,
}

#[derive(Clone, Debug)]
pub struct NewMailbox {
    pub parent_id: Option<MailboxId>,
    /// One path segment.
    pub name: String,
    pub subscribed: bool,
}

/// A rename, move or subscription change. `None` leaves that part alone;
/// `parent_id: Some(None)` moves the mailbox to the top level.
#[derive(Clone, Debug, Default)]
pub struct MailboxChange {
    /// One path segment.
    pub name: Option<String>,
    pub parent_id: Option<Option<MailboxId>>,
    pub subscribed: Option<bool>,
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
    /// Like `store_flags`, with user keywords. Fails with
    /// [`Refusal::TooManyKeywords`] and changes nothing if any message would
    /// end up over the limit.
    async fn update_flags(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
        change: FlagUpdate,
    ) -> Result<Vec<MessageRow>>;
    /// Puts the messages at `uids` in `to` as well, under new UIDs, and
    /// returns `(source uid, new uid)` pairs in the order given. The email
    /// is shared, so flags stay in step; only when `to` already holds it
    /// does the copy become a new email with the same content.
    async fn copy_messages(
        &self,
        account: AccountId,
        from: MailboxId,
        uids: Vec<Uid>,
        to: MailboxId,
    ) -> Result<Vec<(Uid, Uid)>>;
    /// Moves messages to `to`, keeping their email ids. The source keeps a
    /// tombstone. If `to` already holds an email, its existing UID is
    /// reported.
    async fn move_messages(
        &self,
        account: AccountId,
        from: MailboxId,
        uids: Vec<Uid>,
        to: MailboxId,
    ) -> Result<Vec<(Uid, Uid)>>;
    /// Changes an email's keywords and mailboxes in one transaction, and
    /// returns whether anything changed.
    async fn update_email(
        &self,
        account: AccountId,
        email: EmailId,
        change: EmailChange,
    ) -> Result<bool>;
    /// Removes emails from every mailbox and deletes them. Returns the ids
    /// that existed.
    async fn destroy_emails(
        &self,
        account: AccountId,
        emails: Vec<EmailId>,
    ) -> Result<Vec<EmailId>>;
    async fn create_mailbox(&self, account: AccountId, mailbox: NewMailbox) -> Result<Mailbox>;
    /// Renames and moves carry the mailbox's descendants along.
    async fn update_mailbox(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        change: MailboxChange,
    ) -> Result<Mailbox>;
    /// With `remove_emails`, emails left in no mailbox are destroyed.
    async fn destroy_mailbox(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        remove_emails: bool,
    ) -> Result<()>;

    async fn changes_since(
        &self,
        account: AccountId,
        after: Seq,
        limit: i64,
    ) -> Result<Vec<Change>>;
    async fn blob_refs(&self, org: OrgId, hash: &BlobHash) -> Result<i64>;
}
