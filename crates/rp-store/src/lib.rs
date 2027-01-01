//! Metadata storage contract.
//!
//! `Store` is a domain-level trait, not a SQL abstraction, so callers never
//! see SQL. The implementation is `rp-store-postgres`; the [`conformance`]
//! suite pins down the behaviour it must keep.
//!
//! Only `rp-mail` may call the mutating methods.

mod antispam;
mod attachments;
mod branding;
pub mod calendar;
mod compose;
pub mod conformance;
pub mod contacts;
pub mod crypto;
pub mod note;
mod oauth;
mod server_settings;
pub mod sieve;
pub mod spam;
pub mod spam_classify;
pub mod tls;
mod tls_conformance;
mod trace;

pub use antispam::{
    AntispamBlocklistRecord, AntispamCodeRecord, AntispamHealthRecord, AntispamSeed,
    AntispamSenderRecord, AntispamSettingsRecord, AntispamSettingsUpdate, CONFLICT_ANTISPAM_SENDER,
    CONFLICT_ANTISPAM_ZONE,
};
pub use attachments::AttachmentPolicyRecord;
pub use branding::{BrandingImage, BrandingImageInfo, BrandingRecord, BrandingSave};
pub use calendar::CalendarStore;
pub use compose::{IdentityRecord, NewSubmission, NewUpload, Submission, Upload};
pub use contacts::{ContactStore, DirectoryFields, DirectoryUpdate};
pub use crypto::CryptoStore;
pub use note::NoteStore;
pub use oauth::{
    NewOauthGrant, NewOauthToken, OAUTH_CLIENT_METADATA, OAUTH_CLIENT_REGISTERED,
    OAUTH_TOKEN_ACCESS, OAUTH_TOKEN_REFRESH, OauthClient, OauthClock, OauthGrant, OauthGranted,
    OauthRedeemed, OauthRotated, OauthStore, OauthToken, RedeemOauthCode, RotateOauthToken,
};
pub use server_settings::ServerSettingsRecord;
pub use sieve::SieveStore;
pub use spam::{
    BayesStore, CampaignStore, DisagreementRecord, ModelStore, QuarantineQuery, QuarantineRecord,
    ReputationStore, SpamEngineStore, SpamJobRecord, SpamPolicyRecord, SpamSettingsRecord,
    SpamStore,
};
pub use spam_classify::ClassifyStore;
pub use tls::TlsStore;
pub use trace::{
    NewTrace, TRACE_BOUNCED, TRACE_DEFERRED, TRACE_DELIVERED, TRACE_DISCARDED, TRACE_INBOUND,
    TRACE_JUNK, TRACE_OUTBOUND, TRACE_QUEUED, TRACE_REJECTED, Trace, TraceEvent, TracePage,
    TraceQuery, TraceRcpt, TraceSummary, TraceUpdate, TraceWrite, outbound_status,
};

use async_trait::async_trait;
use rp_core::{AccountId, BlobHash, EmailId, MailboxId, OrgId, Seq, Uid};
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
    /// Empty, too long, holds the hierarchy delimiter, or is not Net-Unicode
    /// (RFC 5198): a control character, a line or paragraph separator, an
    /// unassigned code point, a byte order mark in front, or text not in
    /// Normalization Form C.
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
    /// Only notes go in the notes folder, and nothing goes under it
    /// (docs/virtual-folders.md 2, rules 1 and 2).
    NotesMailbox,
    /// An [`QuotaCheck::Enforce`] write would take the account's usage past
    /// its limit (docs/quota.md 1, rule 2).
    OverQuota,
}

/// How a new email meets the account's quota (docs/quota.md 1). There is
/// no default: every caller says which kind of write it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuotaCheck {
    /// A write the user asked for: refused with [`Refusal::OverQuota`]
    /// when `used + size` would pass the limit (rule 2).
    Enforce,
    /// Mail that must not be lost: inbound SMTP accepted at RCPT, DSNs,
    /// the server's own notices. Stored past the limit (rule 6).
    Exempt,
}

/// An account's mail usage and limit, read from one row at one moment
/// (docs/quota.md 1, rule 9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Quota {
    /// Octets: the sum of the sizes of the account's emails.
    pub used: u64,
    /// Octets; `None` is unlimited.
    pub limit: Option<u64>,
}

impl Quota {
    /// Whether `size` more octets fit: the comparison the store makes for
    /// [`QuotaCheck::Enforce`].
    pub fn fits(&self, size: u64) -> bool {
        self.limit
            .is_none_or(|limit| self.used.checked_add(size).is_some_and(|n| n <= limit))
    }
}

/// The hierarchy delimiter. `mailbox.name` is the full path joined with it,
/// which is the IMAP name; JMAP shows only the last segment.
pub const DELIMITER: char = '/';

/// User keywords per email, not counting the four system ones (RFC 8621
/// lets the server choose a limit).
pub const MAX_KEYWORDS: usize = 30;

/// Subscribed names without a mailbox kept per account (see
/// [`Store::lost_subscriptions`]); past this, DELETE and RENAME no longer
/// keep the old names subscribed.
pub const MAX_LOST_SUBSCRIPTIONS: usize = 1000;

/// What IMAP's LIST and LSUB read, at one moment.
#[derive(Clone, Debug, Default)]
pub struct MailboxListing {
    pub mailboxes: Vec<Mailbox>,
    /// Subscribed names without a mailbox (see [`Store::lost_subscriptions`]).
    pub lost_subscriptions: Vec<String>,
    /// Each mailbox's counts, with what was asked for filled in; empty
    /// when nothing was.
    pub counts: std::collections::HashMap<MailboxId, MailboxCounts>,
}

/// Counts of a mailbox that are not kept on [`Mailbox`], so each takes a
/// pass over its messages when asked for. Nothing is stored for them: no
/// counter can drift from the messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CountsWanted {
    pub recent: bool,
    pub deleted: bool,
    pub size: bool,
    pub deleted_storage: bool,
}

impl CountsWanted {
    pub fn any(&self) -> bool {
        self.recent || self.deleted || self.size || self.deleted_storage
    }
}

/// See [`CountsWanted`]; a count that was not asked for is zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MailboxCounts {
    /// Messages still recent (IMAP's `\Recent`).
    pub recent: u32,
    /// Messages with `\Deleted` in this mailbox.
    pub deleted: u32,
    /// The sum of the messages' sizes in octets, each as `MessageRow::size`
    /// gives it (IMAP's STATUS SIZE, RFC 8438).
    pub size: u64,
    /// The sum of the sizes of the messages with `\Deleted` in this
    /// mailbox, as `size` counts them (IMAP's STATUS DELETED-STORAGE, RFC
    /// 9208 5.1; docs/quota.md 4).
    pub deleted_storage: u64,
}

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
    /// More mailboxes for the same email (an email in several mailboxes
    /// is one email, as in JMAP). Usually empty.
    pub extra_mailboxes: Vec<MailboxId>,
    /// Keywords set in the same transaction (lowercase, JMAP syntax). Its
    /// system flags are added to `sys_flags`.
    pub keywords: KeywordSet,
    pub blob_hash: BlobHash,
    pub size: u64,
    pub internal_date: i64,
    pub sys_flags: i64,
    /// Opaque to the store: cached envelope and structure from `rp-mime`.
    pub meta: String,
    /// Queue the message for the iMIP worker: it has a calendar part and
    /// was delivered somewhere other than Junk or Trash
    /// (docs/sieve.md 3.3).
    pub imip: bool,
    /// Queue the message for the Autocrypt worker: it has a top-level
    /// `Autocrypt` field and arrived through `Mail::deliver`
    /// (docs/crypto.md 2.3).
    pub crypto_inbox: bool,
    /// The lowercase single `From` address of a message that arrived through
    /// `Mail::deliver`. When the account keeps Autocrypt state for it, the
    /// message is queued for the worker even without the field (it moves
    /// `last_seen`). `None` everywhere else.
    pub autocrypt_from: Option<String>,
    /// Whether the account's quota may refuse it (docs/quota.md 3).
    pub quota: QuotaCheck,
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
    /// Lowercase and valid; see `rp_mail::keyword`.
    pub keywords: Vec<String>,
}

/// The result of a conditional flag change (STORE UNCHANGEDSINCE,
/// RFC 7162 3.1.3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConditionalFlags {
    /// Rows that changed, with their new modseq.
    pub changed: Vec<MessageRow>,
    /// UIDs left alone because their modseq was above the given one,
    /// ascending.
    pub modified: Vec<Uid>,
}

/// Everything an email's keywords can say: system flags plus user keywords.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeywordSet {
    pub sys_flags: i64,
    pub keywords: Vec<String>,
}

/// A change to one email as a whole, as JMAP `Email/set` makes it. `None`
/// leaves that part alone.
///
/// The `add_*` and `remove_*` parts are applied, after any replacement, to
/// the email as it is when the store holds the account's lock, not as the
/// caller last read it. A patch of one keyword or one mailbox must use
/// them: a whole set built from an earlier read would undo whatever
/// another session changed in between. Something in both an `add_*` and
/// its `remove_*` is removed.
#[derive(Clone, Debug, Default)]
pub struct EmailChange {
    /// The complete new set of keywords.
    pub keywords: Option<KeywordSet>,
    pub add_keywords: KeywordSet,
    pub remove_keywords: KeywordSet,
    /// The complete new set of mailboxes.
    pub mailboxes: Option<Vec<MailboxId>>,
    pub add_mailboxes: Vec<MailboxId>,
    pub remove_mailboxes: Vec<MailboxId>,
}

/// What an email must still be for [`Store::destroy_unsent_email`] to
/// destroy it: exactly what its creator stored, and never submitted.
#[derive(Clone, Debug, Default)]
pub struct UnsentEmail {
    /// Every mailbox that holds it, none of them with `\Deleted` set.
    pub mailboxes: Vec<MailboxId>,
    /// Its system flags and user keywords, all of them.
    pub keywords: KeywordSet,
}

/// A send in progress, from [`Store::begin_sending`].
pub type SendingMark = i64;

/// What [`Store::destroy_unsent_email`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsentDestroy {
    Destroyed,
    /// There was no such email.
    Missing,
    /// A submission is recorded for the email, so it was kept. Checked
    /// first: a send that also moved the email to Sent is reported as the
    /// send it was, not as a change.
    Submitted,
    /// The email has a mark of [`Store::begin_sending`], so it was kept:
    /// a send of it is under way, or ended without learning whether the
    /// outbound queue took its message, which may be there with no
    /// submission recorded; or a send that queued nothing failed to
    /// remove its mark.
    Sending,
    /// The email differs from what was expected, and was kept.
    Changed,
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

/// What a queue row says of a message handed to the outbound queue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueueRow {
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

/// A message handed to the outbound queue. It can only be made from a
/// [`QueueRow`] and the proof that its blob's bytes went through the
/// attachment scan (docs/attachments.md rules 6 and 12): nothing reaches
/// the outbound queue unchecked, and what was checked is what is queued.
/// Its fields are read through the row and cannot change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewQueuedMessage {
    row: QueueRow,
}

impl NewQueuedMessage {
    /// The row, if `checked` is the proof for its blob's bytes.
    pub fn new(row: QueueRow, checked: &rp_mime::attachments::Checked) -> Option<Self> {
        (row.blob_hash.0 == checked.sha256()).then_some(Self { row })
    }

    /// The same checked bytes under another id (queued again).
    pub fn with_id(&self, id: String) -> Self {
        Self {
            row: QueueRow {
                id,
                ..self.row.clone()
            },
        }
    }
}

impl std::ops::Deref for NewQueuedMessage {
    type Target = QueueRow;

    fn deref(&self) -> &QueueRow {
        &self.row
    }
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
    /// [`DKIM_PENDING`], [`DKIM_ACTIVE`] or [`DKIM_RETIRED`].
    pub state: String,
    /// When it started signing; `None` while pending.
    pub activated_at: Option<i64>,
}

/// Created and waiting for its DNS record; does not sign yet.
pub const DKIM_PENDING: &str = "pending";
/// Signs mail. A domain has at most one per algorithm.
pub const DKIM_ACTIVE: &str = "active";
/// Replaced by a newer key, kept so mail already sent keeps verifying.
pub const DKIM_RETIRED: &str = "retired";

/// How stale a web session's `last_seen_at` may get before a lookup
/// rewrites it. Idle expiry is measured in hours, so a minute of slack costs
/// nothing and saves a write per request.
pub const WEB_SESSION_TOUCH_SECS: i64 = 60;

/// How stale an account's `last_login_at` may get before a login rewrites
/// it. Mail clients log in many times an hour; a minute is precise enough.
pub const LOGIN_TOUCH_SECS: i64 = 60;

/// Role names stored in `role_grant`.
pub const ROLE_SERVER_ADMIN: &str = "server_admin";
pub const ROLE_DOMAIN_ADMIN: &str = "domain_admin";
/// The scope of a server-wide grant.
pub const SCOPE_ALL: &str = "*";

/// `StoreError::Conflict` reasons the admin operations report. Anything
/// else in a `Conflict` is a unique constraint.
pub const CONFLICT_LAST_SERVER_ADMIN: &str = "last server_admin";
pub const CONFLICT_DOMAIN_NOT_EMPTY: &str = "domain not empty";
pub const CONFLICT_PRIMARY_ADDRESS: &str = "primary address";
pub const CONFLICT_DKIM_NOT_PENDING: &str = "dkim key not pending";
pub const CONFLICT_DKIM_ACTIVE: &str = "dkim key active";

/// One role held by an account. `scope` is [`SCOPE_ALL`] or a domain.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Grant {
    pub role: String,
    pub scope: String,
}

impl Grant {
    pub fn server_admin() -> Self {
        Self {
            role: ROLE_SERVER_ADMIN.into(),
            scope: SCOPE_ALL.into(),
        }
    }

    pub fn domain_admin(domain: &str) -> Self {
        Self {
            role: ROLE_DOMAIN_ADMIN.into(),
            scope: domain.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainInfo {
    pub name: String,
    pub org_id: OrgId,
    /// Accounts whose login is in this domain.
    pub users: u64,
    /// Addresses in this domain that are not an account's login.
    pub aliases: u64,
    /// Unix seconds.
    pub created_at: i64,
}

/// An account with what administration shows about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountInfo {
    pub account: Account,
    pub disabled: bool,
    /// `None` is unlimited.
    pub quota_bytes: Option<u64>,
    pub used_bytes: u64,
    /// Every address except the login, sorted.
    pub aliases: Vec<String>,
    /// Sorted.
    pub grants: Vec<Grant>,
    pub created_at: i64,
    pub last_login_at: Option<i64>,
    /// What the directory shows besides the name and addresses
    /// (docs/contacts.md 6.1).
    pub directory: DirectoryFields,
}

/// An address that is not its account's login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliasInfo {
    pub address: String,
    pub account_id: AccountId,
    pub account_login: String,
}

/// A page request for the admin lists. Results are ordered by their natural
/// key (domain name, login, address); `after` is the last key of the
/// previous page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListQuery {
    /// Only items in these domains. `None` is every domain.
    pub domains: Option<Vec<String>>,
    /// Case-insensitive substring.
    pub q: Option<String>,
    pub after: Option<String>,
    pub limit: u32,
    /// Accounts only: `Some(true)` those hidden from the directory,
    /// `Some(false)` those shown in it (docs/contacts.md 6.1).
    pub hidden: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page<T> {
    pub items: Vec<T>,
    /// The key to pass as `after` for the next page, if there is one.
    pub next: Option<String>,
    /// Matches for the query, ignoring `after` and `limit`.
    pub total: u64,
}

#[derive(Clone, Debug)]
pub struct NewAccount {
    pub org: OrgId,
    pub address: String,
    pub display_name: String,
    /// The PHC string of the password.
    pub password_hash: String,
    pub quota_bytes: Option<u64>,
    pub grants: Vec<Grant>,
    /// Directory fields to set on the new account's entry.
    pub directory: Option<DirectoryUpdate>,
}

/// Fields left `None` keep their value.
#[derive(Clone, Debug, Default)]
pub struct AccountUpdate {
    pub display_name: Option<String>,
    pub password_hash: Option<String>,
    pub disabled: Option<bool>,
    pub quota_bytes: Option<Option<u64>>,
    /// Replaces every grant.
    pub grants: Option<Vec<Grant>>,
    /// When the password changes or the account is disabled, its web
    /// sessions end, except the one with this token hash, and so does every
    /// OAuth grant (docs/mcp.md 4.6).
    pub keep_session: Option<String>,
    /// Changes to the account's directory entry (docs/contacts.md 6.1).
    pub directory: Option<DirectoryUpdate>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub domains: u64,
    pub users: u64,
    pub messages: u64,
    pub storage_bytes: u64,
}

#[async_trait]
pub trait Store: Send + Sync + 'static {
    /// The mail filter half of the same store (docs/sieve.md 3), which
    /// only `rp-mail`'s filter code calls.
    fn sieve(&self) -> &dyn SieveStore;
    /// The OAuth authorization server's half (docs/mcp.md 4.7), which only
    /// `rp-mail`'s OAuth code calls.
    fn oauth(&self) -> &dyn OauthStore;
    /// The notes half (docs/virtual-folders.md), which only `rp-mail`'s
    /// note code calls.
    fn notes(&self) -> &dyn NoteStore;
    /// The content filter engine's half (docs/spam-engine.md 9), which only
    /// `rp-mail`'s spam code calls.
    fn spam(&self) -> &dyn SpamStore;
    /// The server's TLS certificate and its ACME state (docs/acme.md),
    /// which `rp-acme`'s controller, the admin API and the certificate
    /// loader call.
    fn tls(&self) -> &dyn TlsStore;

    async fn create_org(&self, name: &str) -> Result<OrgId>;
    async fn add_domain(&self, org: OrgId, domain: &str) -> Result<()>;
    async fn domain_exists(&self, domain: &str) -> Result<bool>;
    async fn org_of_domain(&self, domain: &str) -> Result<Option<OrgId>>;

    // Administration (docs/admin-api.md). Changes that would leave the
    // server without an enabled server_admin fail with
    // `Conflict(CONFLICT_LAST_SERVER_ADMIN)`, but only if one existed.

    /// Creates the domain with an organization of its own.
    async fn create_domain(&self, domain: &str) -> Result<DomainInfo>;
    async fn domain_info(&self, domain: &str) -> Result<Option<DomainInfo>>;
    async fn list_domains(&self, query: ListQuery) -> Result<Page<DomainInfo>>;
    /// Fails with `Conflict(CONFLICT_DOMAIN_NOT_EMPTY)` while the domain has
    /// users or aliases. Domain admin grants for it go with it.
    async fn delete_domain(&self, domain: &str) -> Result<()>;
    /// `create_account` plus password, quota and grants, in one transaction.
    async fn create_account_with(&self, new: NewAccount) -> Result<Account>;
    async fn account_info(&self, account: AccountId) -> Result<Option<AccountInfo>>;
    /// `domains` filters by the login's domain; `q` matches login and
    /// display name.
    async fn list_accounts(&self, query: ListQuery) -> Result<Page<AccountInfo>>;
    async fn update_account(&self, account: AccountId, update: AccountUpdate) -> Result<()>;
    /// Deletes the account with its mail, addresses, credentials, grants,
    /// sessions and OAuth grants. Blob references drop as on expunge.
    async fn delete_account(&self, account: AccountId) -> Result<()>;
    /// `domains` filters by the alias's domain; `q` matches the alias and
    /// its account's login.
    async fn list_aliases(&self, query: ListQuery) -> Result<Page<AliasInfo>>;
    /// Fails with `Conflict(CONFLICT_PRIMARY_ADDRESS)` for a login.
    async fn delete_alias(&self, address: &str) -> Result<()>;
    async fn grants(&self, account: AccountId) -> Result<Vec<Grant>>;
    /// Records a successful password check at `now`, at most every
    /// [`LOGIN_TOUCH_SECS`]. Returns `false`, recording nothing, if the
    /// account is disabled or gone.
    async fn record_login(&self, account: AccountId, now: i64) -> Result<bool>;
    /// Counts over `domains`, or the whole server.
    async fn totals(&self, domains: Option<Vec<String>>) -> Result<Totals>;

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

    /// Sets an account's first credential of `kind`, as a new account
    /// gets its password. `Conflict` if it already has one: a replacement
    /// must end the sessions the old one opened, in the transaction that
    /// holds the account lock a login waits for before it opens a session,
    /// and only [`Store::update_account`] (`password_hash`) does that.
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
    /// [`Store::create_web_session`] for a login that verified the
    /// password whose stored hash is `password_hash`. Creates the session
    /// and returns `true` only if that is still the account's password and
    /// the account is enabled, checked in the same transaction as the
    /// insert under the account lock that a password change
    /// ([`Store::update_account`]) takes: a login that checked a password
    /// a concurrent change replaced opens nothing, and a session inserted
    /// first is one the change deletes.
    async fn create_login_web_session(
        &self,
        token_hash: &str,
        account: AccountId,
        password_hash: &str,
        now: i64,
        expires_at: i64,
    ) -> Result<bool>;
    /// Returns the session's account if `now` is before its absolute expiry,
    /// it was last used after `idle_cutoff` and the account is not
    /// disabled, and records the use. The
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

    /// Stores one email in its mailbox and its `extra_mailboxes`, with its
    /// keywords. `Refused(TooManyKeywords)` over [`MAX_KEYWORDS`], and
    /// `Refused(NoMailbox)` if one of those mailboxes does not exist (any
    /// more): the caller may have looked it up just before another session
    /// deleted it.
    /// `Refused(OverQuota)` when `email.quota` is `Enforce` and it does not
    /// fit (docs/quota.md 1, rule 2).
    async fn deliver(&self, email: NewEmail) -> Result<Delivered>;
    /// The account's usage and limit (docs/quota.md 1, rule 9).
    /// `NotFound("account")` for an unknown account.
    async fn quota(&self, account: AccountId) -> Result<Quota>;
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
    /// `update_flags` for the messages whose modseq is at most
    /// `unchanged_since`; the others are reported in `modified` and not
    /// touched. The check and the change are atomic with respect to every
    /// other change to the account.
    async fn update_flags_unchanged_since(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
        change: FlagUpdate,
        unchanged_since: Seq,
    ) -> Result<ConditionalFlags>;
    /// UIDs that left `mailbox` (expunged, moved or destroyed) with a
    /// modseq above `since`, ascending: what QRESYNC reports as VANISHED.
    /// `None` if tombstones that old may have been purged, so the answer
    /// is not known.
    async fn vanished(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        since: Seq,
    ) -> Result<Option<Vec<Uid>>>;
    /// The lowest modseq at which any of `uids` left `mailbox`, from its
    /// tombstones. `None` if `uids` is empty or one of them has no
    /// tombstone (it is still there, or its tombstone was purged), so the
    /// answer is not known.
    async fn first_removal(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
    ) -> Result<Option<Seq>>;
    /// IMAP's `\\Recent` (RFC 3501 2.3.2). A mailbox keeps the lowest UID no
    /// IMAP session has been shown yet; the messages from it up are recent.
    /// This claims them for one session, up to `through`, the largest UID
    /// that session has read: it returns the UID they start at and moves
    /// the mark past `through`, or returns `None` if nothing up to
    /// `through` was left to claim. Of two sessions asking at once, only
    /// one is given each message.
    async fn claim_recent(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        through: Uid,
    ) -> Result<Option<Uid>>;
    /// The lowest UID of `mailbox` that is still recent, without claiming
    /// anything: what a read-only session shows.
    async fn recent_from(&self, account: AccountId, mailbox: MailboxId) -> Result<Uid>;
    /// The mailbox and the counts in `wanted`, read together so that they
    /// belong to the mailbox's other counters (IMAP's STATUS).
    async fn mailbox_counts(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        wanted: CountsWanted,
    ) -> Result<(Mailbox, MailboxCounts)>;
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
    /// Destroys one email as [`Store::destroy_emails`] does, but only
    /// while it is still as `expected` says and no submission is recorded
    /// for it, checked under the account's lock: a step undoing what its
    /// own caller stored, which must not destroy what another session
    /// made of it in the meantime (moved it, flagged it, or sent it).
    async fn destroy_unsent_email(
        &self,
        account: AccountId,
        email: EmailId,
        expected: UnsentEmail,
    ) -> Result<UnsentDestroy>;
    /// JMAP's create. Subscriptions follow JMAP here: `subscribed` is the
    /// mailbox's, as asked, and a subscription left at its name (see
    /// [`Store::lost_subscriptions`]) is dropped.
    async fn create_mailbox(&self, account: AccountId, mailbox: NewMailbox) -> Result<Mailbox>;
    /// Creates the mailbox whose path has the segments `path`, with every
    /// ancestor that is missing, as one change: under the account's lock,
    /// so no ancestor is renamed halfway, and a refusal leaves nothing
    /// behind. [`Refusal::NameTaken`] if the mailbox itself exists.
    /// `subscribed` is for every mailbox this creates; one made at a name
    /// that stayed subscribed is subscribed too (IMAP subscribes names).
    async fn create_mailbox_path(
        &self,
        account: AccountId,
        path: Vec<String>,
        subscribed: bool,
    ) -> Result<Mailbox>;
    /// Gives the mailbox named `from`, and everything under it, the path
    /// with the segments `to`. Missing ancestors of `to` are created, not
    /// subscribed, in the same change, as in
    /// [`create_mailbox_path`](Self::create_mailbox_path). IMAP's RENAME:
    /// the old names stay subscribed (RFC 9051 6.3.6), the subscriptions
    /// also go to the new names, and a new name that stayed subscribed
    /// is subscribed.
    async fn rename_mailbox_path(
        &self,
        account: AccountId,
        from: String,
        to: Vec<String>,
    ) -> Result<Mailbox>;
    /// Creates the mailbox at `path`, as
    /// [`create_mailbox_path`](Self::create_mailbox_path) does and not
    /// subscribed, and moves every message of `from` into it, as one
    /// change: all of it happens or none does. IMAP's RENAME of INBOX.
    async fn create_mailbox_from(
        &self,
        account: AccountId,
        path: Vec<String>,
        from: MailboxId,
    ) -> Result<Mailbox>;
    /// Renames and moves carry the mailbox's descendants along. JMAP's
    /// update (and IMAP's SUBSCRIBE): subscriptions follow the mailbox, as
    /// in [`Store::create_mailbox`], and none stays at the old names.
    async fn update_mailbox(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        change: MailboxChange,
    ) -> Result<Mailbox>;
    /// With `remove_emails`, emails left in no mailbox are destroyed.
    /// JMAP's destroy: the subscription goes with the mailbox.
    async fn destroy_mailbox(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        remove_emails: bool,
    ) -> Result<()>;
    /// IMAP's DELETE of the mailbox named `name`, looked up under the
    /// account's lock: as [`Store::destroy_mailbox`] with `remove_emails`,
    /// but a subscribed mailbox leaves its name subscribed (RFC 9051
    /// 6.3.7; see [`Store::lost_subscriptions`]). Returns the id deleted;
    /// [`Refusal::NoMailbox`] if there is no such mailbox.
    async fn destroy_mailbox_path(&self, account: AccountId, name: String) -> Result<MailboxId>;
    /// The subscribed names that have no mailbox, sorted. IMAP subscribes
    /// to names (RFC 9051 6.3.7): DELETE and RENAME leave the old names
    /// subscribed. A mailbox made at such a name takes the subscription
    /// (IMAP) or drops it (JMAP), and the name leaves this list: a name is
    /// never both a mailbox and in this list.
    async fn lost_subscriptions(&self, account: AccountId) -> Result<Vec<String>>;
    /// The mailboxes, the subscribed names without one and the counts in
    /// `wanted` for each mailbox `counted` picks, all read at one moment:
    /// no name is both a mailbox and lost, and no count is from another
    /// moment. Mailboxes `counted` leaves out cost nothing to count.
    async fn mailbox_listing(
        &self,
        account: AccountId,
        wanted: CountsWanted,
        counted: &(dyn for<'m> Fn(&'m Mailbox) -> bool + Sync),
    ) -> Result<MailboxListing>;
    /// IMAP's SUBSCRIBE and UNSUBSCRIBE of `name`, looked up under the
    /// account's lock. False only for SUBSCRIBE of a name that is neither a
    /// mailbox nor subscribed already; UNSUBSCRIBE of any name succeeds
    /// (RFC 9051 6.3.7, 6.3.8).
    async fn set_subscription(
        &self,
        account: AccountId,
        name: String,
        subscribed: bool,
    ) -> Result<bool>;

    async fn changes_since(
        &self,
        account: AccountId,
        after: Seq,
        limit: i64,
    ) -> Result<Vec<Change>>;

    /// Adds a message to the outbound queue with every recipient pending,
    /// takes a reference on its blob and traces a `queued` event per
    /// recipient, all in one transaction. `NotFound` if the account is gone.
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
    /// Every key of the domain in any state, newest first.
    async fn dkim_keys(&self, domain: &str) -> Result<Vec<DkimKeyRecord>>;
    /// Stores a key and says whether it did. It does not when the selector
    /// is taken, or when the domain already has a key of that algorithm in
    /// that state (`active` or `pending`): nodes racing to create a
    /// domain's first key all end up using the same one.
    async fn add_dkim_key(&self, key: DkimKeyRecord) -> Result<bool>;
    /// Makes a pending key the active one and retires the key it replaces,
    /// in one transaction. `NotFound` for an unknown selector,
    /// `Conflict(CONFLICT_DKIM_NOT_PENDING)` for an active or retired one.
    async fn activate_dkim_key(
        &self,
        domain: &str,
        selector: &str,
        now: i64,
    ) -> Result<DkimKeyRecord>;
    /// Deletes a pending or retired key. `NotFound` for an unknown
    /// selector, `Conflict(CONFLICT_DKIM_ACTIVE)` for the active key.
    async fn delete_dkim_key(&self, domain: &str, selector: &str) -> Result<()>;

    /// The number that grows with every antispam configuration change.
    async fn antispam_revision(&self) -> Result<i64>;
    async fn antispam_settings(&self) -> Result<AntispamSettingsRecord>;
    /// Starts the database's antispam configuration from `seed` unless
    /// something was saved before, and says whether it did.
    async fn seed_antispam(&self, seed: AntispamSeed) -> Result<bool>;
    async fn update_antispam_settings(&self, update: AntispamSettingsUpdate) -> Result<()>;
    /// Every blocklist, oldest first.
    async fn antispam_blocklists(&self) -> Result<Vec<AntispamBlocklistRecord>>;
    /// `Conflict(CONFLICT_ANTISPAM_ZONE)` when the zone is taken.
    async fn add_antispam_blocklist(&self, blocklist: AntispamBlocklistRecord) -> Result<()>;
    /// Rewrites a blocklist except its `kind`, `preset` and `created_at`.
    /// `NotFound`, or `Conflict(CONFLICT_ANTISPAM_ZONE)`.
    async fn update_antispam_blocklist(&self, blocklist: AntispamBlocklistRecord) -> Result<()>;
    async fn delete_antispam_blocklist(&self, id: &str) -> Result<()>;
    /// Records a blocklist's health without counting as a change; false
    /// when the blocklist is gone.
    async fn set_antispam_blocklist_health(
        &self,
        id: &str,
        health: AntispamHealthRecord,
    ) -> Result<bool>;
    /// Every allowed and blocked sender, newest first.
    async fn antispam_senders(&self) -> Result<Vec<AntispamSenderRecord>>;
    /// `Conflict(CONFLICT_ANTISPAM_SENDER)` when `(kind, value)` exists.
    async fn add_antispam_sender(&self, sender: AntispamSenderRecord) -> Result<()>;
    async fn delete_antispam_sender(&self, id: &str) -> Result<()>;

    // The look of the web apps (docs/branding.md).

    /// The branding and its images' descriptions, read at once; the
    /// default record when none was saved. Pages read this and the images
    /// without a session, so both fail soon, and free what they hold, when
    /// the database is stuck.
    async fn branding(&self) -> Result<BrandingRecord>;
    async fn branding_image(&self, slot: &str) -> Result<Option<BrandingImage>>;
    /// Saves the texts and the images together, only if the stored
    /// revision is `expected` (0: none stored), and returns the result;
    /// `None`, with nothing changed, when the revision was another.
    async fn save_branding(
        &self,
        save: BrandingSave,
        expected: i64,
    ) -> Result<Option<BrandingRecord>>;

    // Server-wide settings (docs/server-settings.md).

    /// `None` when none were saved.
    async fn server_settings(&self) -> Result<Option<ServerSettingsRecord>>;
    /// Saves `document` under the next revision, only if the stored one is
    /// `expected` (0: none stored), and returns what was saved; `None`,
    /// with nothing changed, when the revision was another.
    async fn save_server_settings(
        &self,
        document: String,
        updated_at: i64,
        expected: i64,
    ) -> Result<Option<ServerSettingsRecord>>;

    // Blocked attachment types (docs/attachments.md). Domains are passed
    // normalised.

    /// The stored policies of those of `domains` that have one.
    async fn attachment_policies(&self, domains: &[String]) -> Result<Vec<AttachmentPolicyRecord>>;
    /// Saves `record` under a new revision, taken from one sequence for
    /// every domain so that none is ever given twice, only if the stored
    /// revision is `expected` (0: none stored), in one statement, and
    /// returns what was saved; `None` when the revision was another.
    /// `NotFound` for an unknown domain. `record.revision` is ignored.
    async fn save_attachment_policy(
        &self,
        record: AttachmentPolicyRecord,
        expected: i64,
    ) -> Result<Option<AttachmentPolicyRecord>>;
    /// `None` when the domain does not exist, else its stored policy if it
    /// has one: one read.
    async fn domain_attachment_policy(
        &self,
        domain: &str,
    ) -> Result<Option<Option<AttachmentPolicyRecord>>>;
    /// The domains of the account's addresses (lower case), sorted, each
    /// with its stored policy if it has one, read at once.
    async fn account_attachment_policies(
        &self,
        account: AccountId,
    ) -> Result<Vec<(String, Option<AttachmentPolicyRecord>)>>;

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
    /// Notes, under the account's lock, that a send of `email` begins, and
    /// returns the mark to end it with, or `None` when the account has no
    /// such email. A send reads the email after this and records its
    /// submission only after the outbound queue took the message, so
    /// [`Store::destroy_unsent_email`] keeps an email with a mark: without
    /// it, a destroy between that read and that record would remove an
    /// email whose message is leaving.
    async fn begin_sending(
        &self,
        account: AccountId,
        email: EmailId,
    ) -> Result<Option<SendingMark>>;
    /// Removes a mark of [`Store::begin_sending`]. A mark that is gone
    /// already is no error.
    async fn end_sending(&self, account: AccountId, mark: SendingMark) -> Result<()>;
    /// Deletes the marks of [`Store::begin_sending`] made before `before`,
    /// of every account, and returns how many. For marks no send will end:
    /// its process stopped, or it failed without learning whether the
    /// queue took its message.
    async fn delete_sending_marks(&self, before: i64) -> Result<u64>;
    async fn submission(&self, account: AccountId, id: Seq) -> Result<Option<Submission>>;
    /// All of the account's submissions, oldest first.
    async fn submissions(&self, account: AccountId) -> Result<Vec<Submission>>;

    // The message trace (tracking center). Only `rp-mail`'s trace writer
    // calls `write_traces`.

    /// Applies trace writes in order, in one transaction. A trace whose id
    /// exists is not written again, and an update for a trace that does
    /// not exist is skipped, so repeating a batch is harmless.
    async fn write_traces(&self, writes: Vec<TraceWrite>) -> Result<()>;
    async fn search_traces(&self, query: TraceQuery) -> Result<TracePage>;
    async fn trace(&self, id: &str) -> Result<Option<Trace>>;
    /// Deletes up to `limit` traces that began before `before`, oldest
    /// first, with their recipients and events, and returns how many.
    async fn purge_traces(&self, before: i64, limit: u32) -> Result<u64>;
    /// Takes the lease of the scheduled job `name` for `owner` until
    /// `until`, and says whether it did: only when nobody else holds an
    /// unexpired lease. The holder may renew.
    async fn claim_job(&self, name: &str, owner: &str, now: i64, until: i64) -> Result<bool>;
}
