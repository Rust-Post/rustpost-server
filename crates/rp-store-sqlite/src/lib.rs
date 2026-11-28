//! SQLite backend for the single-node tier.
//!
//! SQLite allows one writer at a time, so a single actor owns the write
//! connection and batches queued operations into one transaction, each in its
//! own savepoint. Callers are answered only after COMMIT, and a batch shares
//! one fsync, which is what makes concurrent delivery affordable.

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
use sqlx::SqliteConnection;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::{ConnectOptions, Connection};
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

const MAX_BATCH: usize = 64;

fn map_err(error: sqlx::Error) -> StoreError {
    if let sqlx::Error::Database(db) = &error
        && db.is_unique_violation()
    {
        return StoreError::Conflict("unique constraint");
    }
    StoreError::Backend(error.to_string())
}

rp_store::define_sql_ops!(sqlx::SqliteConnection, sqlx::sqlite::SqliteRow);

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type Finish = Box<dyn FnOnce(Result<()>) + Send>;

struct JobResult {
    ok: bool,
    finish: Finish,
}

type Run = Box<dyn for<'c> FnOnce(&'c mut SqliteConnection) -> BoxFuture<'c, JobResult> + Send>;

struct Job {
    run: Run,
    /// Fails the job without running it.
    abort: Box<dyn FnOnce(StoreError) + Send>,
}

pub struct SqliteStore {
    reads: SqlitePool,
    writes: mpsc::Sender<Job>,
}

impl SqliteStore {
    /// Opens or creates the database, applying pending migrations. Fails if
    /// the database was migrated by a newer version of RustPost.
    pub async fn open(path: &Path) -> Result<Self> {
        let url = format!("sqlite://{}", path.display());
        let options = SqliteConnectOptions::from_str(&url)
            .map_err(map_err)?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            // FULL fsyncs the WAL on every commit. We acknowledge mail right
            // after COMMIT, so NORMAL could lose acknowledged messages.
            .synchronous(SqliteSynchronous::Full)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(10));

        let mut writer = options.clone().connect().await.map_err(map_err)?;
        sqlx::migrate!("./migrations")
            .run(&mut writer)
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        let reads = SqlitePoolOptions::new()
            .max_connections(8)
            .connect_with(options)
            .await
            .map_err(map_err)?;

        let (writes, jobs) = mpsc::channel(1024);
        tokio::spawn(write_loop(writer, jobs));
        Ok(Self { reads, writes })
    }

    async fn write<T, F>(&self, op: F) -> Result<T>
    where
        T: Send + 'static,
        F: for<'c> FnOnce(&'c mut SqliteConnection) -> BoxFuture<'c, Result<T>> + Send + 'static,
    {
        let (reply, answer) = oneshot::channel();
        let reply = Arc::new(Mutex::new(Some(reply)));
        let send = move |reply: &Arc<Mutex<Option<oneshot::Sender<Result<T>>>>>, value| {
            if let Some(reply) = reply.lock().ok().and_then(|mut slot| slot.take()) {
                let _ = reply.send(value);
            }
        };
        let (abort_reply, run_reply) = (reply.clone(), reply);
        let job = Job {
            abort: Box::new(move |error| send(&abort_reply, Err(error))),
            run: Box::new(move |conn| {
                Box::pin(async move {
                    match op(conn).await {
                        Ok(value) => JobResult {
                            ok: true,
                            finish: Box::new(move |commit| {
                                send(&run_reply, commit.map(|()| value));
                            }),
                        },
                        Err(error) => JobResult {
                            ok: false,
                            finish: Box::new(move |_| send(&run_reply, Err(error))),
                        },
                    }
                })
            }),
        };
        let gone = || StoreError::Backend("sqlite writer stopped".into());
        self.writes.send(job).await.map_err(|_| gone())?;
        answer.await.map_err(|_| gone())?
    }
}

async fn write_loop(mut conn: SqliteConnection, mut jobs: mpsc::Receiver<Job>) {
    while let Some(first) = jobs.recv().await {
        if let Err(error) = sqlx::raw_sql("BEGIN IMMEDIATE").execute(&mut conn).await {
            tracing::error!(%error, "could not begin sqlite transaction");
            (first.abort)(map_err(error));
            continue;
        }

        let mut finishes = Vec::new();
        let mut next = Some(first);
        while let Some(job) = next.take() {
            finishes.extend(run_in_savepoint(&mut conn, job).await);
            if finishes.len() < MAX_BATCH {
                next = jobs.try_recv().ok();
            }
        }

        let committed = sqlx::raw_sql("COMMIT")
            .execute(&mut conn)
            .await
            .map(|_| ())
            .map_err(map_err);
        if committed.is_err() {
            let _ = sqlx::raw_sql("ROLLBACK").execute(&mut conn).await;
        }
        for finish in finishes {
            finish(clone_result(&committed));
        }
    }
    let _ = conn.close().await;
}

fn clone_result(result: &Result<()>) -> Result<()> {
    match result {
        Ok(()) => Ok(()),
        Err(error) => Err(StoreError::Backend(error.to_string())),
    }
}

async fn run_in_savepoint(conn: &mut SqliteConnection, job: Job) -> Option<Finish> {
    if let Err(error) = sqlx::raw_sql("SAVEPOINT job").execute(&mut *conn).await {
        tracing::error!(%error, "could not create savepoint");
        (job.abort)(map_err(error));
        return None;
    }
    let result = (job.run)(conn).await;
    let cleanup = if result.ok {
        "RELEASE job"
    } else {
        "ROLLBACK TO job; RELEASE job"
    };
    if let Err(error) = sqlx::raw_sql(sqlx::AssertSqlSafe(cleanup))
        .execute(&mut *conn)
        .await
    {
        // The job's writes may still be in the transaction, so it must fail
        // the whole batch rather than report success or a clean rollback.
        tracing::error!(%error, "could not close savepoint");
        let _ = sqlx::raw_sql("ROLLBACK").execute(&mut *conn).await;
    }
    Some(result.finish)
}

macro_rules! write {
    ($self:ident, |$c:ident| $op:expr) => {
        $self
            .write(move |$c| Box::pin(async move { $op.await }))
            .await
    };
}

macro_rules! read {
    ($self:ident, |$c:ident| $op:expr) => {{
        let mut guard = $self.reads.acquire().await.map_err(map_err)?;
        let $c = &mut *guard;
        $op.await
    }};
}

#[async_trait]
impl Store for SqliteStore {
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
        write!(self, |c| ops::set_credential(c, account, kind, secret))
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

    async fn create_mailbox(
        &self,
        account: AccountId,
        mailbox: rp_store::NewMailbox,
    ) -> Result<Mailbox> {
        write!(self, |c| ops::create_mailbox(c, account, mailbox))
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
            remove_emails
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
        // The single writer serializes claims, so the portable statement is
        // already exclusive here.
        let lease_owner = lease_owner.to_owned();
        write!(self, |c| ops::claim_deliveries(
            c,
            ops::CLAIM_DELIVERIES,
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

    async fn claim_job(&self, name: &str, owner: &str, now: i64, until: i64) -> Result<bool> {
        let (name, owner) = (name.to_owned(), owner.to_owned());
        write!(self, |c| ops::claim_job(c, name, owner, now, until))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread")]
    async fn conformance() {
        let dirs = Arc::new(Mutex::new(Vec::new()));
        rp_store::conformance::run_all(|| {
            let dirs = dirs.clone();
            async move {
                let dir = tempfile::tempdir().unwrap();
                let store = SqliteStore::open(&dir.path().join("t.db")).await.unwrap();
                dirs.lock().unwrap().push(dir);
                Arc::new(store) as Arc<dyn Store>
            }
        })
        .await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn failed_operation_does_not_poison_its_batch() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(SqliteStore::open(&dir.path().join("t.db")).await.unwrap());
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
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        drop(SqliteStore::open(&path).await.unwrap());

        let url = format!("sqlite://{}", path.display());
        let mut conn = SqliteConnectOptions::from_str(&url)
            .unwrap()
            .connect()
            .await
            .unwrap();
        sqlx::raw_sql(
            "INSERT INTO _sqlx_migrations              (version, description, success, checksum, execution_time)              VALUES (999999, 'future', 1, x'00', 0)",
        )
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();

        assert!(SqliteStore::open(&path).await.is_err());
    }
}
