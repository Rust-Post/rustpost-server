//! The mail domain: the single API through which protocols read and change
//! mail. Keeping every mutation here is what stops IMAP and JMAP from
//! drifting apart.

pub mod admin;
pub mod antispam;
pub mod attachments;
pub mod branding;
pub mod classify;
mod compose;
mod dkim;
pub mod keyword;
mod limit;
pub mod note;
pub mod oauth;
mod organize;
mod outbound;
mod queue;
pub mod server_settings;
pub mod sieve;
pub mod spam;
pub mod spam_bayes;
pub mod spam_campaign;
pub mod spam_model;
pub mod spam_reputation;
#[cfg(test)]
mod spam_tests;
pub mod spam_writer;
mod submit;
pub mod trace;

pub use admin::{AdminError, AdminResult};
pub use compose::{Identity, UPLOAD_TTL};
pub use dkim::{DkimKeyInfo, DkimState};
pub use limit::{MemoryRateLimiter, RateLimiter, Unlimited};
pub use organize::MAX_MAILBOX_NAME;
pub use queue::OutboundPolicy;
pub use rp_blob::BlobWriter;
pub use rp_store::{
    DeliveryEvent, DeliveryResult, DeliveryUpdate, QueuedMessage, QueuedRcpt, RcptStatus,
};
pub use rp_store::{NewSubmission, Submission, Upload};
pub use submit::{SentRecipient, SubmitEnvelope, SubmitObserver, Submitted, valid_address};
pub use trace::SubmitOrigin;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rp_blob::{BlobError, BlobStore};
use rp_bus::{Bus, LocalBus, Subscription};
use rp_core::{AccountId, EmailId, MailboxId, OrgId, Seq, Uid, domain_of};
use rp_store::{Delivered, NewEmail, Store, StoreError};
pub use rp_store::{Quota, QuotaCheck};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub use rp_mime::{BodyNode, Envelope, MessageMeta, filter_headers, header_block};
pub use rp_store::{
    Account, ConditionalFlags, CountsWanted, EmailRecord, FlagChange, FlagOp, InMailbox, Mailbox,
    MailboxCounts, MailboxListing, MessageRow,
};
pub use rp_store::{
    DELIMITER, EmailChange, FlagUpdate, KeywordSet, MAX_KEYWORDS, MailboxChange, Refusal,
    SendingMark, UnsentDestroy, UnsentEmail,
};

#[derive(Debug, Error)]
pub enum MailError {
    #[error("submission refused: {0}")]
    Submission(String),
    /// The sender's domain refuses an attachment (docs/attachments.md
    /// rule 6): a submission refusal that carries the refusal as data.
    #[error("submission refused: {}", .0.text())]
    Attachment(rp_mime::attachments::Refusal),
    /// The account sent too much recently; try again later.
    #[error("sending rate limit exceeded")]
    RateLimited,
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Blob(#[from] BlobError),
    #[error("password hashing failed: {0}")]
    Hash(String),
    #[error("corrupt message metadata")]
    CorruptMeta,
    #[error("no secure random numbers: {0}")]
    Random(String),
    /// The attachment scan did not finish (docs/attachments.md).
    #[error("attachment scan failed: {0}")]
    Scan(String),
    /// A submission failed before anything was handed to the queue: the
    /// message was not sent, and will not be (a failure, unlike the
    /// refusals `Submission`, `Attachment` and `RateLimited`).
    #[error("nothing was queued: {0}")]
    NotQueued(Box<MailError>),
}

pub type Result<T> = std::result::Result<T, MailError>;

impl MailError {
    /// The rule the change broke, if it was refused rather than failed.
    pub fn refusal(&self) -> Option<Refusal> {
        match self {
            MailError::Store(StoreError::Refused(why)) => Some(*why),
            _ => None,
        }
    }

    /// The object the change named does not exist (any more).
    pub fn is_not_found(&self) -> bool {
        matches!(self, MailError::Store(StoreError::NotFound(_)))
    }

    /// A message's data could not be read because the message is gone:
    /// another session or protocol removed it after this one listed it.
    pub fn is_gone(&self) -> bool {
        matches!(
            self,
            MailError::Store(StoreError::NotFound(_)) | MailError::Blob(BlobError::NotFound(_))
        )
    }

    /// Whether what is wrong is this one message, and will be the next time
    /// too: the others can still be read, so a protocol should answer for
    /// them rather than give up.
    pub fn is_unreadable(&self) -> bool {
        matches!(
            self,
            MailError::CorruptMeta | MailError::Blob(BlobError::Corrupt(_))
        )
    }
}

/// Length of a base64url-encoded 32-byte session token.
const TOKEN_LEN: usize = 43;

fn token_hash(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn secs(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

/// A new web session's token, and its start and absolute expiry.
fn new_session(lifetime: Duration) -> Result<(String, i64, i64)> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| MailError::Random(e.to_string()))?;
    let now = unix_now();
    Ok((
        URL_SAFE_NO_PAD.encode(bytes),
        now,
        now.saturating_add(secs(lifetime)),
    ))
}

/// A password login that succeeded: the account, and the stored password
/// hash it was verified against, which [`Mail::open_login_session`]
/// requires to still be the account's. No `Debug`, for the hash.
pub struct WebLogin {
    pub account: Account,
    verified: String,
}

#[derive(Clone)]
pub struct Mail {
    store: Arc<dyn Store>,
    blobs: Arc<dyn BlobStore>,
    policy: Arc<OutboundPolicy>,
    wakeup: Arc<tokio::sync::Notify>,
    bus: Arc<dyn Bus>,
    /// What the configuration file says about the inbound filter.
    antispam: Arc<antispam::Defaults>,
    /// The server settings until an administrator saves some.
    server_settings: Arc<server_settings::ServerSettings>,
    applied_settings: Arc<server_settings::Applied>,
    tracer: Arc<trace::Tracer>,
    /// Whether the message trace is recorded.
    tracing: bool,
    /// Whether delivered mail is queued for the Autocrypt worker.
    crypto_inbox: bool,
    /// Told about every accepted submission (recent recipients).
    observer: Option<Arc<dyn SubmitObserver>>,
    /// Compiled Sieve scripts on this node.
    sieve_cache: Arc<sieve::Cache>,
    /// Whether explicit moves into and out of Junk are queued for the
    /// classifiers: on once a node runs their worker (shared by clones).
    spam_learning: Arc<std::sync::atomic::AtomicBool>,
    /// Called on the scan's thread as each outbound scan starts (tests:
    /// to see that it started, and to make it take its time).
    #[cfg(test)]
    scan_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Called as each outbound scan is handed to its thread, in the same
    /// poll as the charge is held (tests: where a drop stops giving the
    /// rate back).
    #[cfg(test)]
    dispatch_hook: Option<Arc<dyn Fn() + Send + Sync>>,
    /// Awaited before an outbound message is signed and checked (tests:
    /// the time before the scan, where a drop gives the rate back).
    #[cfg(test)]
    prepare_hook: Option<PrepareHook>,
}

/// See `Mail::prepare_hook`.
#[cfg(test)]
pub(crate) type PrepareHook =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

impl Mail {
    /// With a bus that reaches sessions in this process only.
    pub fn new(store: Arc<dyn Store>, blobs: Arc<dyn BlobStore>) -> Self {
        Self::with_bus(store, blobs, Arc::new(LocalBus::new()))
    }

    pub fn with_bus(store: Arc<dyn Store>, blobs: Arc<dyn BlobStore>, bus: Arc<dyn Bus>) -> Self {
        Self {
            store,
            blobs,
            policy: Arc::new(OutboundPolicy::default()),
            wakeup: Arc::new(tokio::sync::Notify::new()),
            bus,
            antispam: Arc::new(antispam::Defaults::default()),
            server_settings: Arc::default(),
            applied_settings: Arc::default(),
            tracer: Arc::new(trace::Tracer::new()),
            tracing: true,
            crypto_inbox: true,
            observer: None,
            sieve_cache: Arc::new(sieve::Cache::new()),
            spam_learning: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            #[cfg(test)]
            scan_hook: None,
            #[cfg(test)]
            dispatch_hook: None,
            #[cfg(test)]
            prepare_hook: None,
        }
    }

    /// See `prepare_hook`.
    #[cfg(test)]
    pub(crate) fn with_prepare_hook(mut self, hook: PrepareHook) -> Self {
        self.prepare_hook = Some(hook);
        self
    }

    /// See `dispatch_hook`.
    #[cfg(test)]
    pub(crate) fn with_dispatch_hook(mut self, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.dispatch_hook = Some(hook);
        self
    }

    /// See `scan_hook`.
    #[cfg(test)]
    pub(crate) fn with_scan_hook(mut self, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.scan_hook = Some(hook);
        self
    }

    /// Turns queueing delivered mail for the Autocrypt worker on or off
    /// (docs/crypto.md 2.3). It is on by default; a server without the
    /// crypto feature turns it off, since nothing would take the rows.
    pub fn with_crypto_inbox(mut self, enabled: bool) -> Self {
        self.crypto_inbox = enabled;
        self
    }

    /// Wakes up when mail of `account` changes, through any protocol.
    pub fn subscribe(&self, account: AccountId) -> Subscription {
        self.bus.subscribe(account)
    }

    /// Every method that changes mail calls this after its commit, so
    /// sessions watching the account look again.
    fn changed(&self, account: AccountId) {
        self.bus.publish(account);
    }

    /// Wakes sessions watching `account` after another domain (calendars)
    /// committed a change to it: one bus for everything an account holds.
    pub fn publish(&self, account: AccountId) {
        self.bus.publish(account);
    }

    pub async fn create_org(&self, name: &str) -> Result<OrgId> {
        Ok(self.store.create_org(name).await?)
    }

    pub async fn add_domain(&self, org: OrgId, domain: &str) -> Result<()> {
        Ok(self.store.add_domain(org, domain).await?)
    }

    pub async fn create_user(
        &self,
        org: OrgId,
        address: &str,
        display_name: &str,
        password: String,
    ) -> Result<Account> {
        let hash = rp_identity::hash_password(password)
            .await
            .map_err(MailError::Hash)?;
        let account = self
            .store
            .create_account(org, address, display_name)
            .await?;
        self.store
            .set_credential(account.id, "password", &hash)
            .await?;
        Ok(account)
    }

    /// Returns the account only if the password is right and the account is
    /// not disabled, and records the login. Unknown logins take as long as
    /// wrong passwords, and the password of a disabled account is checked
    /// like any other before it is refused.
    pub async fn authenticate(&self, login: &str, password: String) -> Result<Option<Account>> {
        Ok(self
            .authenticate_web(login, password)
            .await?
            .map(|login| login.account))
    }

    /// [`Mail::authenticate`] for a login that opens a web session: it
    /// also remembers which stored password it verified, for
    /// [`Mail::open_login_session`].
    pub async fn authenticate_web(
        &self,
        login: &str,
        password: String,
    ) -> Result<Option<WebLogin>> {
        // No login has a NUL, which the database would refuse as an error.
        let account = match login.contains('\0') {
            true => None,
            false => self.store.account_by_login(login).await?,
        };
        let Some(account) = account else {
            rp_identity::verify_dummy(password).await;
            return Ok(None);
        };
        let Some(stored) = self.store.credential(account.id, "password").await? else {
            rp_identity::verify_dummy(password).await;
            return Ok(None);
        };
        if !rp_identity::verify_password(password, stored.clone()).await {
            return Ok(None);
        }
        let enabled = self.store.record_login(account.id, unix_now()).await?;
        Ok(enabled.then_some(WebLogin {
            account,
            verified: stored,
        }))
    }

    /// Starts a web session and returns its token: 32 random bytes,
    /// base64url. Only the token's hash reaches the store. Nothing is
    /// checked about how the caller came by `account`: a password login
    /// uses [`Mail::open_login_session`] instead.
    pub async fn open_web_session(&self, account: &Account, lifetime: Duration) -> Result<String> {
        let (token, now, expires_at) = new_session(lifetime)?;
        self.store
            .create_web_session(&token_hash(&token), account.id, now, expires_at)
            .await?;
        Ok(token)
    }

    /// Starts a web session for a password login, unless the password it
    /// verified was changed meanwhile or the account was disabled: `None`,
    /// which the caller answers like a wrong password. Otherwise a login
    /// that checked the old password just before a reset could open a
    /// session after it, which the reset never ended and which could then
    /// approve OAuth grants. The check and the insert are one transaction
    /// under the lock a password change takes.
    pub async fn open_login_session(
        &self,
        login: &WebLogin,
        lifetime: Duration,
    ) -> Result<Option<String>> {
        let (token, now, expires_at) = new_session(lifetime)?;
        let opened = self
            .store
            .create_login_web_session(
                &token_hash(&token),
                login.account.id,
                &login.verified,
                now,
                expires_at,
            )
            .await?;
        Ok(opened.then_some(token))
    }

    /// Returns the session's account unless it expired or sat idle longer
    /// than `idle`.
    pub async fn web_session(&self, token: &str, idle: Duration) -> Result<Option<Account>> {
        // Anything else cannot be one of ours; skip the database.
        if token.len() != TOKEN_LEN {
            return Ok(None);
        }
        let now = unix_now();
        Ok(self
            .store
            .web_session(&token_hash(token), now, now.saturating_sub(secs(idle)))
            .await?)
    }

    pub async fn close_web_session(&self, token: &str) -> Result<()> {
        Ok(self.store.delete_web_session(&token_hash(token)).await?)
    }

    /// Deletes expired sessions and returns how many.
    pub async fn purge_web_sessions(&self, idle: Duration) -> Result<u64> {
        let now = unix_now();
        Ok(self
            .store
            .delete_expired_web_sessions(now, now.saturating_sub(secs(idle)))
            .await?)
    }

    /// The account's mail usage and limit (docs/quota.md 1, rule 9).
    pub async fn quota(&self, account: AccountId) -> Result<Quota> {
        Ok(self.store.quota(account).await?)
    }

    pub async fn lookup_recipient(&self, address: &str) -> Result<Option<Account>> {
        Ok(self.store.account_by_address(address).await?)
    }

    pub async fn is_local_domain(&self, address: &str) -> Result<bool> {
        match domain_of(address) {
            Some(domain) => Ok(self.store.domain_exists(domain).await?),
            None => Ok(false),
        }
    }

    pub async fn org_of_domain(&self, domain: &str) -> Result<Option<OrgId>> {
        Ok(self.store.org_of_domain(domain).await?)
    }

    /// Stores in the account's INBOX, unchecked: no filter, no
    /// attachment check, and past the quota if need be, as mail accepted
    /// from outside (docs/quota.md 1, rule 6). For tests only (feature
    /// `test-support`); mail arrives through inbound SMTP or the queue.
    #[cfg(any(test, feature = "test-support"))]
    pub async fn deliver(&self, account: &Account, raw: Arc<Vec<u8>>) -> Result<Delivered> {
        self.store_accepted(account, raw).await
    }

    /// Stores mail inbound SMTP already accepted and checked in the
    /// account's INBOX, past the quota if need be (docs/quota.md 1, rule
    /// 6): a message released from quarantine passed the attachment check
    /// before it was held (docs/attachments.md rule 12).
    pub(crate) async fn store_accepted(
        &self,
        account: &Account,
        raw: Arc<Vec<u8>>,
    ) -> Result<Delivered> {
        let inbox = self
            .store
            .mailbox_by_name(account.id, "INBOX")
            .await?
            .ok_or(StoreError::NotFound("INBOX"))?;
        // Only mail delivered to the INBOX goes to the iMIP worker: not
        // Junk, not IMAP APPEND, not drafts (docs/calendar.md section 6.5).
        let meta = rp_mime::parse(&raw);
        let mut queues = Queues {
            imip: has_calendar_part(&meta.body),
            ..Queues::default()
        };
        // The Autocrypt worker sees messages with the field, and those from
        // peers it already knows (docs/crypto.md 2.3); the store decides the
        // second part in the delivery's transaction.
        if self.crypto_inbox {
            queues.crypto_inbox = !rp_mime::header_values(&raw, "Autocrypt").is_empty();
            let senders: Vec<&str> = meta
                .envelope
                .from
                .iter()
                .filter_map(|addr| addr.address.as_deref())
                .collect();
            if let [from] = senders.as_slice() {
                queues.autocrypt_from = Some(rp_core::normalize_address(from));
            }
        }
        let placement = Placement {
            mailbox: inbox.id,
            ..Placement::default()
        };
        self.store_message(account, placement, raw, meta, queues, QuotaCheck::Exempt)
            .await
    }

    /// Delivers a message judged to be spam: into the mailbox with the
    /// `junk` role, with the `$junk` keyword. The store keeps role
    /// mailboxes from being deleted; should this one be missing all the
    /// same, the message goes to the INBOX, still marked.
    ///
    /// The keyword is stored with the message, in one transaction: set
    /// afterwards, it could be refused (another session may have given the
    /// new message all the keywords it may have) after the message was
    /// stored and announced, and the delivery would fail with the message
    /// in Junk.
    pub async fn deliver_junk(&self, account: &Account, raw: Arc<Vec<u8>>) -> Result<Delivered> {
        let mailboxes = self.store.mailboxes(account.id).await?;
        let with_role = |role: &str| mailboxes.iter().find(|m| m.role.as_deref() == Some(role));
        let target = with_role("junk")
            .or_else(|| with_role("inbox"))
            .ok_or(StoreError::NotFound("INBOX"))?;
        let placement = Placement {
            mailbox: target.id,
            keywords: keyword::split([keyword::JUNK]),
            ..Placement::default()
        };
        let meta = rp_mime::parse(&raw);
        let queues = Queues::default();
        self.store_message(account, placement, raw, meta, queues, QuotaCheck::Exempt)
            .await
    }

    /// Adds a message to a mailbox. The blob is durable before metadata
    /// commits, so a crash can leave an orphan blob but never a message that
    /// points at nothing.
    pub async fn append(
        &self,
        account: &Account,
        mailbox: MailboxId,
        raw: Arc<Vec<u8>>,
        sys_flags: i64,
        internal_date: Option<i64>,
    ) -> Result<Delivered> {
        let placement = Placement {
            mailbox,
            keywords: KeywordSet {
                sys_flags,
                keywords: Vec::new(),
            },
            internal_date,
            ..Placement::default()
        };
        self.append_to(account, placement, raw).await
    }

    /// Adds a message as [`Self::append`] does, with everything
    /// `placement` gives it in the same transaction: no other session sees
    /// the message without its keywords or its other mailboxes, and no
    /// change made in between can make the rest fail after the message
    /// was stored. Refused whole when a mailbox is gone
    /// ([`Refusal::NoMailbox`]), there are too many keywords
    /// ([`Refusal::TooManyKeywords`]) or it does not fit in the quota
    /// ([`Refusal::OverQuota`], docs/quota.md 1, rule 2).
    pub async fn append_to(
        &self,
        account: &Account,
        placement: Placement,
        raw: Arc<Vec<u8>>,
    ) -> Result<Delivered> {
        let meta = rp_mime::parse(&raw);
        let queues = Queues::default();
        self.store_message(account, placement, raw, meta, queues, QuotaCheck::Enforce)
            .await
    }

    async fn store_message(
        &self,
        account: &Account,
        placement: Placement,
        raw: Arc<Vec<u8>>,
        meta: MessageMeta,
        queues: Queues,
        quota: QuotaCheck,
    ) -> Result<Delivered> {
        let Placement {
            mailbox,
            others,
            keywords,
            internal_date,
        } = placement;
        let meta = rp_mime::encode_meta(&meta);
        let size = raw.len() as u64;
        // Before the bytes are written: a refused write would leave them
        // behind with nothing pointing at them. The store checks again,
        // and only its answer counts (docs/quota.md 1, rules 2 and 3).
        if quota == QuotaCheck::Enforce && !self.store.quota(account.id).await?.fits(size) {
            return Err(StoreError::Refused(rp_store::Refusal::OverQuota).into());
        }
        let blob_hash = self.blobs.put(account.org_id, raw).await?;
        let internal_date = internal_date.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });
        let delivered = self
            .store
            .deliver(NewEmail {
                org_id: account.org_id,
                account_id: account.id,
                mailbox_id: mailbox,
                extra_mailboxes: others,
                keywords,
                blob_hash,
                size,
                internal_date,
                sys_flags: 0,
                meta,
                imip: queues.imip,
                crypto_inbox: queues.crypto_inbox,
                autocrypt_from: queues.autocrypt_from,
                quota,
            })
            .await?;
        self.changed(account.id);
        Ok(delivered)
    }

    pub async fn mailboxes(&self, account: AccountId) -> Result<Vec<Mailbox>> {
        Ok(self.store.mailboxes(account).await?)
    }

    pub async fn mailbox(&self, account: AccountId, name: &str) -> Result<Option<Mailbox>> {
        Ok(self.store.mailbox_by_name(account, name).await?)
    }

    pub async fn messages(
        &self,
        account: AccountId,
        mailbox: MailboxId,
    ) -> Result<Vec<MessageRow>> {
        Ok(self.store.messages(account, mailbox).await?)
    }

    pub async fn meta(&self, account: AccountId, row: &MessageRow) -> Result<MessageMeta> {
        let json = self.store.email_meta(account, row.email_id).await?;
        rp_mime::decode_meta(&json).ok_or(MailError::CorruptMeta)
    }

    pub async fn raw(&self, org: OrgId, row: &MessageRow) -> Result<Vec<u8>> {
        Ok(self.blobs.get(org, &row.blob_hash).await?)
    }

    /// Looks an email up by id, for protocols that do not address mail by
    /// mailbox and UID.
    pub async fn email(&self, account: AccountId, email: EmailId) -> Result<Option<EmailRecord>> {
        Ok(self.store.email(account, email).await?)
    }

    pub async fn email_meta(&self, account: AccountId, email: EmailId) -> Result<MessageMeta> {
        let json = self.store.email_meta(account, email).await?;
        rp_mime::decode_meta(&json).ok_or(MailError::CorruptMeta)
    }

    pub async fn email_raw(&self, org: OrgId, email: &EmailRecord) -> Result<Vec<u8>> {
        Ok(self.blobs.get(org, &email.blob_hash).await?)
    }

    /// The account's change sequence for one kind of object; it moves
    /// whenever an object of that kind changes.
    pub async fn state(&self, account: AccountId, kind: &str) -> Result<Seq> {
        Ok(self.store.state(account, kind).await?)
    }

    /// Entries of the account's change log after `after`, in order, at
    /// most `limit` of them: what JMAP `/changes` is computed from.
    pub async fn changes_since(
        &self,
        account: AccountId,
        after: Seq,
        limit: i64,
    ) -> Result<Vec<rp_store::Change>> {
        Ok(self.store.changes_since(account, after, limit).await?)
    }

    pub async fn store_flags(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
        change: FlagChange,
    ) -> Result<Vec<MessageRow>> {
        let changed = self
            .store
            .store_flags(account, mailbox, uids, change)
            .await?;
        if !changed.is_empty() {
            self.changed(account);
        }
        Ok(changed)
    }

    pub async fn expunge(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        only: Option<Vec<Uid>>,
    ) -> Result<Vec<Uid>> {
        let expunged = self.store.expunge(account, mailbox, only).await?;
        if !expunged.is_empty() {
            self.changed(account);
        }
        Ok(expunged)
    }
}

/// Where a new message goes and what it carries, all stored with it in
/// one transaction (see [`Mail::append_to`]).
#[derive(Clone, Debug, Default)]
pub struct Placement {
    /// The mailbox it is stored into first.
    pub mailbox: MailboxId,
    /// More mailboxes for the same email. Usually empty.
    pub others: Vec<MailboxId>,
    /// Its system flags and user keywords.
    pub keywords: KeywordSet,
    /// Its `internalDate`, Unix seconds; now when `None`.
    pub internal_date: Option<i64>,
}

/// The workers a delivered message is queued for.
#[derive(Default)]
struct Queues {
    imip: bool,
    crypto_inbox: bool,
    autocrypt_from: Option<String>,
}

/// Whether the message's own tree (not inside attached messages) has a
/// `text/calendar` or `application/ics` leaf.
fn has_calendar_part(node: &BodyNode) -> bool {
    if node.is_multipart() {
        return node.children.iter().any(has_calendar_part);
    }
    let (kind, sub) = (node.media_type.as_str(), node.media_subtype.as_str());
    (kind.eq_ignore_ascii_case("text") && sub.eq_ignore_ascii_case("calendar"))
        || (kind.eq_ignore_ascii_case("application") && sub.eq_ignore_ascii_case("ics"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_blob::FsBlobStore;

    async fn mail() -> (tempfile::TempDir, Mail) {
        let dir = tempfile::tempdir().unwrap();
        let store = rp_store_postgres::testing::store().await;
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        (dir, Mail::new(Arc::new(store), Arc::new(blobs)))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn authenticates_with_the_right_password_only() {
        let (_dir, mail) = mail().await;
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let password = rp_core::AccountId::generate().to_string();
        mail.create_user(org, "ana@example.org", "Ana", password.clone())
            .await
            .unwrap();

        let ok = mail.authenticate("ANA@example.org", password).await;
        assert!(ok.unwrap().is_some());
        let wrong_password = rp_core::AccountId::generate().to_string();
        let wrong = mail.authenticate("ana@example.org", wrong_password).await;
        assert!(wrong.unwrap().is_none());
        let unknown = mail
            .authenticate(
                "eva@example.org",
                rp_core::AccountId::generate().to_string(),
            )
            .await;
        assert!(unknown.unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_opens_no_session_on_a_password_changed_meanwhile() {
        use crate::admin::UserUpdate;
        let (_dir, mail) = mail().await;
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let password = rp_core::AccountId::generate().to_string();
        let account = mail
            .create_user(org, "ana@example.org", "Ana", password.clone())
            .await
            .unwrap();
        let (lifetime, idle) = (Duration::from_secs(60), Duration::from_secs(3600));
        let login = |password: &str| {
            let (mail, password) = (mail.clone(), password.to_owned());
            async move {
                mail.authenticate_web("ana@example.org", password)
                    .await
                    .unwrap()
                    .expect("the password was refused")
            }
        };
        let change = |update: UserUpdate| {
            let mail = mail.clone();
            async move { mail.update_user(None, account.id, update).await.unwrap() }
        };

        // Nothing changed: the login opens its session.
        let first = login(&password).await;
        assert_eq!(first.account, account);
        let kept = mail.open_login_session(&first, lifetime).await.unwrap();
        let kept = kept.expect("an unchanged password was refused");
        assert!(mail.web_session(&kept, idle).await.unwrap().is_some());

        // A login that checked the password just before a reset, to the
        // same password even, opens nothing after it; the session opened
        // before the reset ended with it.
        let late = login(&password).await;
        change(UserUpdate {
            password: Some(password.clone()),
            ..UserUpdate::default()
        })
        .await;
        assert!(
            mail.open_login_session(&late, lifetime)
                .await
                .unwrap()
                .is_none()
        );
        assert!(mail.web_session(&kept, idle).await.unwrap().is_none());

        // A login after the reset works, unless the account is disabled
        // before its session is opened.
        let after = login(&password).await;
        let opened = mail.open_login_session(&after, lifetime).await.unwrap();
        assert!(opened.is_some());
        let late = login(&password).await;
        change(UserUpdate {
            disabled: Some(true),
            ..UserUpdate::default()
        })
        .await;
        assert!(
            mail.open_login_session(&late, lifetime)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn web_session_round_trip() {
        let (_dir, mail) = mail().await;
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let account = mail
            .create_user(
                org,
                "ana@example.org",
                "Ana",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        let idle = Duration::from_secs(3600);

        let token = mail
            .open_web_session(&account, Duration::from_secs(60))
            .await
            .unwrap();
        assert_eq!(token.len(), TOKEN_LEN);
        let other = mail
            .open_web_session(&account, Duration::from_secs(60))
            .await
            .unwrap();
        assert_ne!(token, other);
        assert_eq!(mail.web_session(&token, idle).await.unwrap(), Some(account));
        assert_eq!(mail.web_session("short", idle).await.unwrap(), None);

        mail.close_web_session(&token).await.unwrap();
        assert_eq!(mail.web_session(&token, idle).await.unwrap(), None);
        assert!(mail.web_session(&other, idle).await.unwrap().is_some());

        let expired = mail
            .open_web_session(&account_of(&mail, &other).await, Duration::ZERO)
            .await
            .unwrap();
        assert_eq!(mail.web_session(&expired, idle).await.unwrap(), None);
        assert_eq!(mail.purge_web_sessions(idle).await.unwrap(), 1);
    }

    async fn account_of(mail: &Mail, token: &str) -> Account {
        let idle = Duration::from_secs(3600);
        mail.web_session(token, idle).await.unwrap().unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn delivered_message_reads_back_byte_for_byte() {
        let (_dir, mail) = mail().await;
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let account = mail
            .create_user(
                org,
                "ana@example.org",
                "Ana",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();

        let raw = b"Subject: Hola\r\n\r\nCuerpo\r\n".to_vec();
        let delivered = mail.deliver(&account, Arc::new(raw.clone())).await.unwrap();
        assert_eq!(delivered.uid, 1);

        let inbox = mail.mailbox(account.id, "INBOX").await.unwrap().unwrap();
        let rows = mail.messages(account.id, inbox.id).await.unwrap();
        assert_eq!(mail.raw(org, &rows[0]).await.unwrap(), raw);
        let meta = mail.meta(account.id, &rows[0]).await.unwrap();
        assert_eq!(meta.envelope.subject.as_deref(), Some("Hola"));
    }

    const INVITATION: &[u8] = b"From: eva@example.net\r\n\
        Subject: Invitation\r\n\
        Content-Type: multipart/mixed; boundary=\"m\"\r\n\
        \r\n\
        --m\r\n\
        Content-Type: multipart/alternative; boundary=\"a\"\r\n\
        \r\n\
        --a\r\n\
        Content-Type: text/plain\r\n\
        \r\n\
        You are invited.\r\n\
        --a\r\n\
        Content-Type: text/calendar; charset=utf-8; method=REQUEST\r\n\
        \r\n\
        BEGIN:VCALENDAR\r\nMETHOD:REQUEST\r\nEND:VCALENDAR\r\n\
        --a--\r\n\
        --m--\r\n";

    #[tokio::test(flavor = "multi_thread")]
    async fn only_inbox_delivery_queues_calendar_mail_for_imip() {
        use rp_store::CalendarStore;
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rp_store_postgres::testing::store().await);
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(store.clone(), Arc::new(blobs));
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let account = mail
            .create_user(
                org,
                "ana@example.org",
                "Ana",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        let invitation = Arc::new(INVITATION.to_vec());
        let ics = Arc::new(
            b"Content-Type: application/ics; name=invite.ics\r\n\r\nBEGIN:VCALENDAR\r\n".to_vec(),
        );
        let plain = Arc::new(b"Subject: Hola\r\n\r\nCuerpo\r\n".to_vec());

        let queued = [
            mail.deliver(&account, invitation.clone()).await.unwrap(),
            mail.deliver(&account, ics).await.unwrap(),
        ];
        let inbox = mail.mailbox(account.id, "INBOX").await.unwrap().unwrap();
        let skipped = [
            mail.deliver(&account, plain).await.unwrap(),
            mail.deliver_junk(&account, invitation.clone())
                .await
                .unwrap(),
            mail.append(&account, inbox.id, invitation, 0, None)
                .await
                .unwrap(),
        ];
        for delivered in queued {
            let status = store.imip_status(account.id, delivered.email_id).await;
            assert_eq!(status.unwrap().unwrap().state, "pending");
        }
        for delivered in skipped {
            let status = store.imip_status(account.id, delivered.email_id).await;
            assert_eq!(status.unwrap(), None);
        }
        // An account with work waiting can still be deleted.
        mail.delete_user(None, account.id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn junk_goes_to_the_junk_mailbox_with_the_keyword() {
        let (_dir, mail) = mail().await;
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let account = mail
            .create_user(
                org,
                "ana@example.org",
                "Ana",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        let raw = Arc::new(b"Subject: Spam\r\n\r\nBuy\r\n".to_vec());

        let delivered = mail.deliver_junk(&account, raw).await.unwrap();
        let inbox = mail.mailbox(account.id, "INBOX").await.unwrap().unwrap();
        let junk = mail.mailbox(account.id, "Junk").await.unwrap().unwrap();
        assert_eq!((inbox.total, junk.total, junk.unseen), (0, 1, 1));
        let record = mail
            .email(account.id, delivered.email_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.keywords, vec!["$junk"]);
        assert_eq!(record.sys_flags, 0);
        // Stored with the message, not changed into it afterwards: the
        // email's only change is its creation.
        let changes = mail.changes_since(account.id, 0, 1_000).await.unwrap();
        let of_email: Vec<&str> = changes
            .iter()
            .filter(|c| c.kind == "email" && c.object_id == delivered.email_id)
            .map(|c| c.op.as_str())
            .collect();
        assert_eq!(of_email, ["c"]);
    }
}
