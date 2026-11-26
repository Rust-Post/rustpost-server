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
}
