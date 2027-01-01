//! The metadata store, on PostgreSQL. It is the only database RustPost
//! supports; blobs live outside it (see `rp-blob`).

use async_trait::async_trait;
use rp_core::{AccountId, BlobHash, EmailId, MailboxId, OrgId, Seq, Uid};
use rp_store::{
    Account, Change, Delivered, DeliveryEvent, DeliveryUpdate, DkimKeyRecord, FlagChange, Mailbox,
    MessageRow, NewEmail, NewQueuedMessage, QueuedMessage, QueuedRcpt, Result, Store, StoreError,
};
use rp_store::{
    AntispamBlocklistRecord, AntispamHealthRecord, AntispamSeed, AntispamSenderRecord,
    AntispamSettingsRecord, AntispamSettingsUpdate,
};
use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};

mod antispam_ops;
mod attachments;
#[cfg(test)]
mod attachments_tests;
mod blob_changes;
#[cfg(test)]
mod blob_changes_tests;
mod blob_refs;
mod branding;
mod calendar;
mod contacts;
mod crypto;
mod inspect;
mod ops;
mod sieve;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;

pub use inspect::{Inspection, SchemaState};

fn map_err(error: sqlx::Error) -> StoreError {
    if let sqlx::Error::Database(db) = &error
        && db.is_unique_violation()
    {
        return StoreError::Conflict("unique constraint");
    }
    StoreError::Backend(error.to_string())
}

pub struct PostgresStore {
    pool: PgPool,
    /// Only for what pages read without a session (see [`branding::pool`]).
    branding_pool: PgPool,
    /// A test store's schema, dropped after the pool.
    #[cfg(any(test, feature = "test-support"))]
    schema: Option<testing::Schema>,
}

impl PostgresStore {
    /// Connects and applies pending migrations. Fails if the database was
    /// migrated by a newer version of RustPost.
    pub async fn open(url: &str) -> Result<Self> {
        let options: PgConnectOptions = url.parse().map_err(map_err)?;
        Self::connect(options, 32, true).await
    }

    /// `lock_migrations` takes the database-wide migration lock, so nodes
    /// starting together migrate one at a time.
    async fn connect(
        options: PgConnectOptions,
        max_connections: u32,
        lock_migrations: bool,
    ) -> Result<Self> {
        let branding_pool = branding::pool(options.clone());
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .connect_with(options)
            .await
            .map_err(map_err)?;
        let mut migrator = sqlx::migrate!("./migrations");
        migrator.set_locking(lock_migrations);
        migrator
            .run(&pool)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(Self {
            pool,
            branding_pool,
            #[cfg(any(test, feature = "test-support"))]
            schema: None,
        })
    }
}

macro_rules! write {
    ($self:ident, |$c:ident| $op:expr) => {{
        let mut tx = $self.pool.begin().await.map_err(map_err)?;
        let result = {
            let $c = &mut *tx;
            $op.await?
        };
        tx.commit().await.map_err(map_err)?;
        Ok(result)
    }};
}

macro_rules! read {
    ($self:ident, |$c:ident| $op:expr) => {{
        let mut guard = $self.pool.acquire().await.map_err(map_err)?;
        let $c = &mut *guard;
        $op.await
    }};
}

// After the macros above, which they use.
mod note;
#[cfg(test)]
mod note_tests;
mod oauth;
#[cfg(test)]
mod quota_tests;
mod sched_queue;
mod server_settings;
mod spam_bayes;
#[cfg(test)]
mod spam_bayes_tests;
mod spam_campaign;
mod spam_classify;
mod spam_engine;
#[cfg(test)]
mod spam_engine_tests;
mod spam_model;
#[cfg(test)]
mod spam_model_tests;
mod spam_reputation;
#[cfg(test)]
mod spam_reputation_tests;
mod tls;
#[cfg(test)]
mod tls_tests;

/// The server (`host:port`, or a socket's directory) and the database that
/// `url` names, to show. Never the password, and the user only where it
/// names the database as well: PostgreSQL takes it for a URL without one.
pub fn location(url: &str) -> Result<(String, String)> {
    let options: PgConnectOptions = url.parse().map_err(map_err)?;
    let host = match options.get_socket() {
        Some(socket) => socket.display().to_string(),
        None => format!("{}:{}", options.get_host(), options.get_port()),
    };
    let name = options.get_database().unwrap_or(options.get_username());
    Ok((host, name.to_owned()))
}

#[async_trait]
impl Store for PostgresStore {
    fn sieve(&self) -> &dyn rp_store::SieveStore {
        self
    }

    fn oauth(&self) -> &dyn rp_store::OauthStore {
        self
    }

    fn notes(&self) -> &dyn rp_store::NoteStore {
        self
    }

    fn spam(&self) -> &dyn rp_store::SpamStore {
        self
    }

    fn tls(&self) -> &dyn rp_store::TlsStore {
        self
    }

    async fn create_org(&self, name: &str) -> Result<OrgId> {
        let name = name.to_owned();
        write!(self, |c| ops::create_org(c, name))
    }

    async fn add_domain(&self, org: OrgId, domain: &str) -> Result<()> {
        let domain = domain.to_owned();
        write!(self, |c| ops::add_domain(c, org, domain))
    }

    async fn domain_exists(&self, domain: &str) -> Result<bool> {
        read!(self, |c| ops::domain_exists(c, domain))
    }

    async fn org_of_domain(&self, domain: &str) -> Result<Option<OrgId>> {
        read!(self, |c| ops::org_of_domain(c, domain))
    }

    async fn create_domain(&self, domain: &str) -> Result<rp_store::DomainInfo> {
        let domain = domain.to_owned();
        write!(self, |c| ops::create_domain(c, domain))
    }

    async fn domain_info(&self, domain: &str) -> Result<Option<rp_store::DomainInfo>> {
        read!(self, |c| ops::domain_info(c, domain))
    }

    async fn list_domains(
        &self,
        query: rp_store::ListQuery,
    ) -> Result<rp_store::Page<rp_store::DomainInfo>> {
        read!(self, |c| ops::list_domains(c, query))
    }

    async fn delete_domain(&self, domain: &str) -> Result<()> {
        let domain = domain.to_owned();
        write!(self, |c| ops::delete_domain(c, domain))
    }

    async fn create_account_with(&self, new: rp_store::NewAccount) -> Result<Account> {
        write!(self, |c| ops::create_account_with(c, new))
    }

    async fn account_info(&self, account: AccountId) -> Result<Option<rp_store::AccountInfo>> {
        read!(self, |c| ops::account_info(c, account))
    }

    async fn list_accounts(
        &self,
        query: rp_store::ListQuery,
    ) -> Result<rp_store::Page<rp_store::AccountInfo>> {
        read!(self, |c| ops::list_accounts(c, query))
    }

    async fn update_account(
        &self,
        account: AccountId,
        update: rp_store::AccountUpdate,
    ) -> Result<()> {
        write!(self, |c| ops::update_account(c, account, update))
    }

    async fn delete_account(&self, account: AccountId) -> Result<()> {
        write!(self, |c| ops::delete_account(c, account))
    }

    async fn list_aliases(
        &self,
        query: rp_store::ListQuery,
    ) -> Result<rp_store::Page<rp_store::AliasInfo>> {
        read!(self, |c| ops::list_aliases(c, query))
    }

    async fn delete_alias(&self, address: &str) -> Result<()> {
        let address = address.to_owned();
        write!(self, |c| ops::delete_alias(c, address))
    }

    async fn grants(&self, account: AccountId) -> Result<Vec<rp_store::Grant>> {
        read!(self, |c| ops::grants(c, account))
    }

    async fn record_login(&self, account: AccountId, now: i64) -> Result<bool> {
        let status = read!(self, |c| ops::login_status(c, account))?;
        let Some((disabled, last_login)) = status else {
            return Ok(false);
        };
        if disabled {
            return Ok(false);
        }
        if last_login.is_none_or(|last| now - last >= rp_store::LOGIN_TOUCH_SECS) {
            write!(self, |c| ops::touch_login(c, account, now))?;
        }
        Ok(true)
    }

    async fn totals(&self, domains: Option<Vec<String>>) -> Result<rp_store::Totals> {
        read!(self, |c| ops::totals(c, domains))
    }

    async fn create_account(
        &self,
        org: OrgId,
        address: &str,
        display_name: &str,
    ) -> Result<Account> {
        let (address, display_name) = (address.to_owned(), display_name.to_owned());
        write!(self, |c| ops::create_account(c, org, address, display_name))
    }

    async fn add_address(&self, account: AccountId, address: &str) -> Result<()> {
        let address = address.to_owned();
        write!(self, |c| ops::add_address(c, account, address))
    }

    async fn account_by_login(&self, login: &str) -> Result<Option<Account>> {
        read!(self, |c| ops::account_by_login(c, login))
    }

    async fn account_by_address(&self, address: &str) -> Result<Option<Account>> {
        read!(self, |c| ops::account_by_address(c, address))
    }

    async fn set_credential(&self, account: AccountId, kind: &str, secret: &str) -> Result<()> {
        let (kind, secret) = (kind.to_owned(), secret.to_owned());
        write!(self, |c| ops::insert_credential(c, account, kind, secret))
    }

    async fn credential(&self, account: AccountId, kind: &str) -> Result<Option<String>> {
        read!(self, |c| ops::credential(c, account, kind))
    }

    async fn create_web_session(
        &self,
        token_hash: &str,
        account: AccountId,
        now: i64,
        expires_at: i64,
    ) -> Result<()> {
        let token_hash = token_hash.to_owned();
        write!(self, |c| ops::create_web_session(
            c, token_hash, account, now, expires_at
        ))
    }

    async fn create_login_web_session(
        &self,
        token_hash: &str,
        account: AccountId,
        password_hash: &str,
        now: i64,
        expires_at: i64,
    ) -> Result<bool> {
        let (token_hash, password_hash) = (token_hash.to_owned(), password_hash.to_owned());
        write!(self, |c| ops::create_login_web_session(
            c,
            token_hash,
            account,
            password_hash,
            now,
            expires_at
        ))
    }

    async fn web_session(
        &self,
        token_hash: &str,
        now: i64,
        idle_cutoff: i64,
    ) -> Result<Option<Account>> {
        let found = read!(self, |c| ops::web_session(c, token_hash, now, idle_cutoff))?;
        let Some((account, last_seen)) = found else {
            return Ok(None);
        };
        if now - last_seen >= rp_store::WEB_SESSION_TOUCH_SECS {
            let token_hash = token_hash.to_owned();
            write!(self, |c| ops::touch_web_session(c, token_hash, now))?;
        }
        Ok(Some(account))
    }

    async fn delete_web_session(&self, token_hash: &str) -> Result<()> {
        let token_hash = token_hash.to_owned();
        write!(self, |c| ops::delete_web_session(c, token_hash))
    }

    async fn delete_expired_web_sessions(&self, now: i64, idle_cutoff: i64) -> Result<u64> {
        write!(self, |c| ops::delete_expired_web_sessions(
            c,
            now,
            idle_cutoff
        ))
    }

    async fn mailboxes(&self, account: AccountId) -> Result<Vec<Mailbox>> {
        read!(self, |c| ops::mailboxes(c, account))
    }

    async fn mailbox_by_name(&self, account: AccountId, name: &str) -> Result<Option<Mailbox>> {
        read!(self, |c| ops::mailbox_by_name(c, account, name))
    }

    async fn messages(&self, account: AccountId, mailbox: MailboxId) -> Result<Vec<MessageRow>> {
        read!(self, |c| ops::messages(c, account, mailbox))
    }

    async fn email_meta(&self, account: AccountId, email: EmailId) -> Result<String> {
        read!(self, |c| ops::email_meta(c, account, email))
    }

    async fn email(
        &self,
        account: AccountId,
        email: EmailId,
    ) -> Result<Option<rp_store::EmailRecord>> {
        read!(self, |c| ops::email(c, account, email))
    }

    async fn state(&self, account: AccountId, kind: &str) -> Result<Seq> {
        read!(self, |c| ops::state(c, account, kind))
    }

    async fn deliver(&self, email: NewEmail) -> Result<Delivered> {
        write!(self, |c| ops::deliver(c, email))
    }

    async fn quota(&self, account: AccountId) -> Result<rp_store::Quota> {
        read!(self, |c| ops::quota(c, account))
    }

    async fn store_flags(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
        change: FlagChange,
    ) -> Result<Vec<MessageRow>> {
        write!(self, |c| ops::store_flags(
            c, account, mailbox, uids, change
        ))
    }

    async fn expunge(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        only: Option<Vec<Uid>>,
    ) -> Result<Vec<Uid>> {
        write!(self, |c| ops::expunge(c, account, mailbox, only))
    }

    async fn update_flags(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
        change: rp_store::FlagUpdate,
    ) -> Result<Vec<MessageRow>> {
        write!(self, |c| ops::update_flags(
            c, account, mailbox, uids, change
        ))
    }

    async fn update_flags_unchanged_since(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
        change: rp_store::FlagUpdate,
        unchanged_since: Seq,
    ) -> Result<rp_store::ConditionalFlags> {
        write!(self, |c| ops::update_flags_unchanged_since(
            c,
            account,
            mailbox,
            uids,
            change,
            unchanged_since
        ))
    }

    async fn vanished(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        since: Seq,
    ) -> Result<Option<Vec<Uid>>> {
        // The floor and the tombstones from one snapshot: a DELETE between
        // two reads would leave an empty history instead of `None`, and
        // the caller's fallback for a deleted mailbox would not run.
        let mut tx = self.pool.begin().await.map_err(map_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(map_err)?;
        let vanished = ops::vanished(&mut tx, account, mailbox, since).await?;
        tx.commit().await.map_err(map_err)?;
        Ok(vanished)
    }

    async fn first_removal(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
    ) -> Result<Option<Seq>> {
        read!(self, |c| ops::first_removal(c, account, mailbox, &uids))
    }

    async fn claim_recent(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        through: Uid,
    ) -> Result<Option<Uid>> {
        write!(self, |c| ops::claim_recent(c, account, mailbox, through))
    }

    async fn recent_from(&self, account: AccountId, mailbox: MailboxId) -> Result<Uid> {
        read!(self, |c| ops::recent_from(c, account, mailbox))
    }

    async fn mailbox_counts(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        wanted: rp_store::CountsWanted,
    ) -> Result<(Mailbox, rp_store::MailboxCounts)> {
        read!(self, |c| ops::mailbox_counts(c, account, mailbox, wanted))
    }

    async fn copy_messages(
        &self,
        account: AccountId,
        from: MailboxId,
        uids: Vec<Uid>,
        to: MailboxId,
    ) -> Result<Vec<(Uid, Uid)>> {
        write!(self, |c| ops::copy_messages(c, account, from, uids, to))
    }

    async fn move_messages(
        &self,
        account: AccountId,
        from: MailboxId,
        uids: Vec<Uid>,
        to: MailboxId,
    ) -> Result<Vec<(Uid, Uid)>> {
        write!(self, |c| ops::move_messages(c, account, from, uids, to))
    }

    async fn update_email(
        &self,
        account: AccountId,
        email: EmailId,
        change: rp_store::EmailChange,
    ) -> Result<bool> {
        write!(self, |c| ops::update_email(c, account, email, change))
    }

    async fn destroy_emails(
        &self,
        account: AccountId,
        emails: Vec<EmailId>,
    ) -> Result<Vec<EmailId>> {
        write!(self, |c| ops::destroy_emails(c, account, emails))
    }

    async fn destroy_unsent_email(
        &self,
        account: AccountId,
        email: EmailId,
        expected: rp_store::UnsentEmail,
    ) -> Result<rp_store::UnsentDestroy> {
        write!(self, |c| ops::destroy_unsent_email(
            c, account, email, expected
        ))
    }

    async fn create_mailbox(
        &self,
        account: AccountId,
        mailbox: rp_store::NewMailbox,
    ) -> Result<Mailbox> {
        write!(self, |c| ops::create_mailbox(c, account, mailbox))
    }

    async fn create_mailbox_path(
        &self,
        account: AccountId,
        path: Vec<String>,
        subscribed: bool,
    ) -> Result<Mailbox> {
        write!(self, |c| ops::create_mailbox_path(
            c, account, path, subscribed
        ))
    }

    async fn rename_mailbox_path(
        &self,
        account: AccountId,
        from: String,
        to: Vec<String>,
    ) -> Result<Mailbox> {
        write!(self, |c| ops::rename_mailbox_path(c, account, from, to))
    }

    async fn create_mailbox_from(
        &self,
        account: AccountId,
        path: Vec<String>,
        from: MailboxId,
    ) -> Result<Mailbox> {
        write!(self, |c| ops::create_mailbox_from(c, account, path, from))
    }

    async fn update_mailbox(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        change: rp_store::MailboxChange,
    ) -> Result<Mailbox> {
        write!(self, |c| ops::update_mailbox(c, account, mailbox, change))
    }

    async fn destroy_mailbox(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        remove_emails: bool,
    ) -> Result<()> {
        write!(self, |c| ops::destroy_mailbox(
            c,
            account,
            mailbox,
            remove_emails,
            false
        ))
    }

    async fn destroy_mailbox_path(&self, account: AccountId, name: String) -> Result<MailboxId> {
        write!(self, |c| ops::destroy_mailbox_path(c, account, &name))
    }

    async fn mailbox_listing(
        &self,
        account: AccountId,
        wanted: rp_store::CountsWanted,
        counted: &(dyn for<'m> Fn(&'m Mailbox) -> bool + Sync),
    ) -> Result<rp_store::MailboxListing> {
        // One snapshot for every read: a mailbox deleted or made in
        // between would otherwise show up twice, or not at all.
        let mut tx = self.pool.begin().await.map_err(map_err)?;
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(map_err)?;
        let listing = ops::mailbox_listing(&mut tx, account, wanted, counted).await?;
        tx.commit().await.map_err(map_err)?;
        Ok(listing)
    }

    async fn lost_subscriptions(&self, account: AccountId) -> Result<Vec<String>> {
        read!(self, |c| ops::lost_subscriptions(c, account))
    }

    async fn set_subscription(
        &self,
        account: AccountId,
        name: String,
        subscribed: bool,
    ) -> Result<bool> {
        write!(self, |c| ops::set_subscription(
            c, account, &name, subscribed
        ))
    }

    async fn changes_since(
        &self,
        account: AccountId,
        after: Seq,
        limit: i64,
    ) -> Result<Vec<Change>> {
        read!(self, |c| ops::changes_since(c, account, after, limit))
    }

    async fn enqueue(&self, message: NewQueuedMessage) -> Result<()> {
        write!(self, |c| ops::enqueue(c, message))
    }

    async fn claim_deliveries(
        &self,
        lease_owner: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> Result<Vec<QueuedRcpt>> {
        let lease_owner = lease_owner.to_owned();
        write!(self, |c| ops::claim_deliveries(
            c,
            lease_owner,
            now,
            lease_until,
            limit
        ))
    }

    async fn finish_delivery(&self, lease_owner: &str, update: DeliveryUpdate) -> Result<bool> {
        let lease_owner = lease_owner.to_owned();
        write!(self, |c| ops::finish_delivery(c, lease_owner, update))
    }

    async fn queued_message(&self, id: &str) -> Result<Option<QueuedMessage>> {
        read!(self, |c| ops::queued_message(c, id))
    }

    async fn queued_recipients(&self, message_id: &str) -> Result<Vec<QueuedRcpt>> {
        read!(self, |c| ops::queued_recipients(c, message_id))
    }

    async fn add_delivery_event(&self, event: DeliveryEvent) -> Result<()> {
        write!(self, |c| ops::add_delivery_event(c, event))
    }

    async fn delivery_events(&self, message_id: &str) -> Result<Vec<DeliveryEvent>> {
        read!(self, |c| ops::delivery_events(c, message_id))
    }

    async fn purge_queue(&self, before: i64) -> Result<u64> {
        write!(self, |c| ops::purge_queue(c, before))
    }

    async fn dkim_keys(&self, domain: &str) -> Result<Vec<DkimKeyRecord>> {
        read!(self, |c| ops::dkim_keys(c, domain))
    }

    async fn add_dkim_key(&self, key: DkimKeyRecord) -> Result<bool> {
        write!(self, |c| ops::add_dkim_key(c, key))
    }

    async fn activate_dkim_key(
        &self,
        domain: &str,
        selector: &str,
        now: i64,
    ) -> Result<DkimKeyRecord> {
        let (domain, selector) = (domain.to_owned(), selector.to_owned());
        write!(self, |c| ops::activate_dkim_key(c, domain, selector, now))
    }

    async fn delete_dkim_key(&self, domain: &str, selector: &str) -> Result<()> {
        let (domain, selector) = (domain.to_owned(), selector.to_owned());
        write!(self, |c| ops::delete_dkim_key(c, domain, selector))
    }

    async fn antispam_revision(&self) -> Result<i64> {
        read!(self, |c| antispam_ops::revision(c))
    }

    async fn antispam_settings(&self) -> Result<AntispamSettingsRecord> {
        read!(self, |c| antispam_ops::settings(c))
    }

    async fn seed_antispam(&self, seed: AntispamSeed) -> Result<bool> {
        write!(self, |c| antispam_ops::seed(c, seed))
    }

    async fn update_antispam_settings(&self, update: AntispamSettingsUpdate) -> Result<()> {
        write!(self, |c| antispam_ops::update_settings(c, update))
    }

    async fn antispam_blocklists(&self) -> Result<Vec<AntispamBlocklistRecord>> {
        read!(self, |c| antispam_ops::blocklists(c))
    }

    async fn add_antispam_blocklist(&self, blocklist: AntispamBlocklistRecord) -> Result<()> {
        write!(self, |c| antispam_ops::add_blocklist(c, blocklist))
    }

    async fn update_antispam_blocklist(&self, blocklist: AntispamBlocklistRecord) -> Result<()> {
        write!(self, |c| antispam_ops::update_blocklist(c, blocklist))
    }

    async fn delete_antispam_blocklist(&self, id: &str) -> Result<()> {
        let id = id.to_owned();
        write!(self, |c| antispam_ops::delete_blocklist(c, id))
    }

    async fn set_antispam_blocklist_health(
        &self,
        id: &str,
        health: AntispamHealthRecord,
    ) -> Result<bool> {
        let id = id.to_owned();
        write!(self, |c| antispam_ops::set_blocklist_health(c, id, health))
    }

    async fn antispam_senders(&self) -> Result<Vec<AntispamSenderRecord>> {
        read!(self, |c| antispam_ops::senders(c))
    }

    async fn add_antispam_sender(&self, sender: AntispamSenderRecord) -> Result<()> {
        write!(self, |c| antispam_ops::add_sender(c, sender))
    }

    async fn delete_antispam_sender(&self, id: &str) -> Result<()> {
        let id = id.to_owned();
        write!(self, |c| antispam_ops::delete_sender(c, id))
    }

    async fn blob_refs(&self, org: OrgId, hash: &BlobHash) -> Result<i64> {
        read!(self, |c| ops::blob_refs(c, org, hash))
    }

    async fn identities(&self, account: AccountId) -> Result<Vec<rp_store::IdentityRecord>> {
        read!(self, |c| ops::identities(c, account))
    }

    async fn set_identity(
        &self,
        account: AccountId,
        identity: rp_store::IdentityRecord,
    ) -> Result<()> {
        write!(self, |c| ops::set_identity(c, account, identity))
    }

    async fn create_upload(&self, upload: rp_store::NewUpload) -> Result<()> {
        write!(self, |c| ops::create_upload(c, upload))
    }

    async fn upload(
        &self,
        account: AccountId,
        hash: &BlobHash,
        now: i64,
    ) -> Result<Option<rp_store::Upload>> {
        read!(self, |c| ops::upload(c, account, hash, now))
    }

    async fn reference_upload(
        &self,
        account: AccountId,
        hash: &BlobHash,
        email: EmailId,
    ) -> Result<()> {
        let hash = hash.clone();
        write!(self, |c| ops::reference_upload(c, account, hash, email))
    }

    async fn delete_expired_uploads(&self, now: i64) -> Result<u64> {
        write!(self, |c| ops::delete_expired_uploads(c, now))
    }

    async fn create_submission(&self, submission: rp_store::NewSubmission) -> Result<Seq> {
        write!(self, |c| ops::create_submission(c, submission))
    }

    async fn begin_sending(
        &self,
        account: AccountId,
        email: EmailId,
    ) -> Result<Option<rp_store::SendingMark>> {
        write!(self, |c| ops::begin_sending(c, account, email))
    }

    async fn end_sending(&self, account: AccountId, mark: rp_store::SendingMark) -> Result<()> {
        write!(self, |c| ops::end_sending(c, account, mark))
    }

    async fn delete_sending_marks(&self, before: i64) -> Result<u64> {
        write!(self, |c| ops::delete_sending_marks(c, before))
    }

    async fn submission(
        &self,
        account: AccountId,
        id: Seq,
    ) -> Result<Option<rp_store::Submission>> {
        read!(self, |c| ops::submission(c, account, id))
    }

    async fn submissions(&self, account: AccountId) -> Result<Vec<rp_store::Submission>> {
        read!(self, |c| ops::submissions(c, account))
    }

    async fn write_traces(&self, writes: Vec<rp_store::TraceWrite>) -> Result<()> {
        write!(self, |c| ops::write_traces(c, writes))
    }

    async fn search_traces(&self, query: rp_store::TraceQuery) -> Result<rp_store::TracePage> {
        read!(self, |c| ops::search_traces(c, query))
    }

    async fn trace(&self, id: &str) -> Result<Option<rp_store::Trace>> {
        read!(self, |c| ops::load_trace(c, id))
    }

    async fn purge_traces(&self, before: i64, limit: u32) -> Result<u64> {
        write!(self, |c| ops::purge_traces(c, before, limit))
    }

    async fn branding(&self) -> Result<rp_store::BrandingRecord> {
        let mut conn = self.branding_pool.acquire().await.map_err(map_err)?;
        branding::load(&mut conn).await
    }

    async fn branding_image(&self, slot: &str) -> Result<Option<rp_store::BrandingImage>> {
        let slot = slot.to_owned();
        let mut conn = self.branding_pool.acquire().await.map_err(map_err)?;
        branding::image(&mut conn, slot).await
    }

    async fn save_branding(
        &self,
        save: rp_store::BrandingSave,
        expected: i64,
    ) -> Result<Option<rp_store::BrandingRecord>> {
        write!(self, |c| branding::save(c, save, expected))
    }

    async fn server_settings(&self) -> Result<Option<rp_store::ServerSettingsRecord>> {
        read!(self, |c| server_settings::load(c))
    }

    async fn save_server_settings(
        &self,
        document: String,
        updated_at: i64,
        expected: i64,
    ) -> Result<Option<rp_store::ServerSettingsRecord>> {
        write!(self, |c| server_settings::save(
            c, document, updated_at, expected
        ))
    }

    async fn attachment_policies(
        &self,
        domains: &[String],
    ) -> Result<Vec<rp_store::AttachmentPolicyRecord>> {
        let domains = domains.to_vec();
        read!(self, |c| attachments::policies(c, domains))
    }

    async fn save_attachment_policy(
        &self,
        record: rp_store::AttachmentPolicyRecord,
        expected: i64,
    ) -> Result<Option<rp_store::AttachmentPolicyRecord>> {
        write!(self, |c| attachments::save(c, record, expected))
    }

    async fn domain_attachment_policy(
        &self,
        domain: &str,
    ) -> Result<Option<Option<rp_store::AttachmentPolicyRecord>>> {
        let domain = domain.to_owned();
        read!(self, |c| attachments::domain_policy(c, domain))
    }

    async fn account_attachment_policies(
        &self,
        account: AccountId,
    ) -> Result<Vec<(String, Option<rp_store::AttachmentPolicyRecord>)>> {
        read!(self, |c| attachments::account_policies(c, account))
    }

    async fn claim_job(&self, name: &str, owner: &str, now: i64, until: i64) -> Result<bool> {
        let (name, owner) = (name.to_owned(), owner.to_owned());
        write!(self, |c| ops::claim_job(c, name, owner, now, until))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test(flavor = "multi_thread")]
    async fn conformance() {
        rp_store::conformance::run_all(|| async {
            Arc::new(testing::store().await) as Arc<dyn Store>
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failed_operation_does_not_affect_concurrent_ones() {
        let store = Arc::new(testing::store().await);
        let mut tasks = Vec::new();
        for i in 0..20 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                // Every odd task collides with the name of the previous one.
                let name = format!("d{}.test", i / 2);
                let org = store.create_org("o").await?;
                store.add_domain(org, &name).await
            }));
        }
        let mut ok = 0;
        for task in tasks {
            ok += usize::from(task.await.unwrap().is_ok());
        }
        assert_eq!(ok, 10);
        for i in 0..10 {
            assert!(store.domain_exists(&format!("d{i}.test")).await.unwrap());
        }
    }

    #[tokio::test]
    async fn refuses_a_database_from_a_newer_version() {
        let store = testing::store().await;
        sqlx::raw_sql(
            "INSERT INTO _sqlx_migrations \
             (version, description, success, checksum, execution_time) \
             VALUES (999999, 'future', true, '\\x00', 0)",
        )
        .execute(&store.pool)
        .await
        .unwrap();
        let Err(error) = store.reopen().await else {
            panic!("opened a database migrated by a newer version");
        };
        assert!(error.to_string().contains("999999"), "{error}");
    }

    /// A node from before send marks deletes an account without knowing
    /// the mark table: it removes the rows it knows of and then the
    /// account. A mark left by a send must go with the account rather than
    /// refuse that (migration 0020).
    #[tokio::test]
    async fn an_account_is_deleted_without_deleting_its_send_marks_first() {
        let store = testing::store().await;
        // An account with nothing but a mark: what the old node's last
        // statement finds.
        sqlx::raw_sql(
            "INSERT INTO org (id, name, created_at) VALUES ('o', 'o', 0); \
             INSERT INTO account \
             (id, org_id, login, display_name, search_shard, change_seq, quota_used) \
             VALUES ('old', 'o', 'ana@example.org', 'Ana', 0, 0, 0), \
                    ('stays', 'o', 'bea@example.org', 'Bea', 0, 0, 0); \
             INSERT INTO email_sending (account_id, email_id, started_at) \
             VALUES ('old', 1, 1), ('old', 2, 1), ('stays', 1, 1)",
        )
        .execute(&store.pool)
        .await
        .unwrap();
        let deleted = sqlx::query("DELETE FROM account WHERE id = 'old'")
            .execute(&store.pool)
            .await
            .expect("a send mark kept its account from being deleted");
        assert_eq!(deleted.rows_affected(), 1);
        // Its marks went with it, and no other account's did.
        let left: Vec<String> = sqlx::query_scalar("SELECT account_id FROM email_sending")
            .fetch_all(&store.pool)
            .await
            .unwrap();
        assert_eq!(left, ["stays"]);
    }

    /// An account with a password, for the login checks below.
    async fn login_account(store: &PostgresStore) -> AccountId {
        let org = store.create_org("o").await.unwrap();
        store.add_domain(org, "example.org").await.unwrap();
        let ana = store
            .create_account(org, "ana@example.org", "Ana")
            .await
            .unwrap();
        store
            .set_credential(ana.id, "password", "old-hash")
            .await
            .unwrap();
        ana.id
    }

    /// A login that verified the old hash waits for a password change in
    /// progress and then opens nothing; the session it would have opened
    /// is not left behind.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_session_waits_for_a_password_change() {
        let store = Arc::new(testing::store().await);
        let ana = login_account(&store).await;
        let mut reset = store.hold_account(ana).await;
        let mut login = tokio::spawn({
            let store = store.clone();
            async move {
                store
                    .create_login_web_session("login", ana, "old-hash", 1_000, i64::MAX)
                    .await
                    .unwrap()
            }
        });
        reset.wait_for_waiter().await;
        let waited = tokio::time::timeout(Duration::from_millis(200), &mut login).await;
        assert!(waited.is_err(), "the login read past the password change");
        reset.change_password("new-hash".into()).await;
        let opened = tokio::time::timeout(Duration::from_secs(10), login).await;
        let opened = opened.expect("the login ended once the change committed");
        assert!(!opened.unwrap(), "a login kept a superseded password");
        assert_eq!(store.web_session("login", 1_000, 0).await.unwrap(), None);
    }

    /// The account row is taken only as strongly as the session's own
    /// reference to it needs (`FOR KEY SHARE`): enough to wait for a
    /// password change, which holds it `FOR UPDATE`, but not for a delivery
    /// or a login being recorded, which only update its counters.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_login_session_does_not_wait_for_a_delivery() {
        let store = Arc::new(testing::store().await);
        let ana = login_account(&store).await;
        let mut delivery = store.pool.begin().await.unwrap();
        sqlx::query("UPDATE account SET quota_used = quota_used + 1 WHERE id = $1")
            .bind(ana.to_string())
            .execute(&mut *delivery)
            .await
            .unwrap();
        let login = store.create_login_web_session("login", ana, "old-hash", 1_000, i64::MAX);
        let opened = tokio::time::timeout(Duration::from_secs(5), login).await;
        assert!(
            matches!(opened, Ok(Ok(true))),
            "a login waited for a delivery: {opened:?}"
        );
        delivery.rollback().await.unwrap();
    }
}
