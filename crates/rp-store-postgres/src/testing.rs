//! Disposable stores for tests, in the database that
//! `RUSTPOST_TEST_POSTGRES_URL` names.
//!
//! Every store gets a schema of its own and runs its migrations there, so
//! tests run in parallel without seeing each other's rows. The schema is
//! dropped with the store. A test process that is killed leaves its schemas
//! behind; the next run drops them once they are an hour old.
//!
//! Without the variable, [`store`] panics with a message that says how to
//! set it. Tests that need a database fail rather than skip, so a run
//! without one never looks like a run that passed.

use crate::PostgresStore;
use rp_core::{AccountId, MailboxId};
use sqlx::postgres::PgConnectOptions;
use sqlx::{AssertSqlSafe, ConnectOptions, Connection, Row};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The environment variable with the URL of a database tests may use.
pub const URL_VAR: &str = "RUSTPOST_TEST_POSTGRES_URL";

const PREFIX: &str = "rp_test_";
/// A schema this old belongs to a test process that died.
const STALE: Duration = Duration::from_secs(3600);
/// Enough for the concurrency checks to interleave, small enough that a
/// parallel run stays well under the server's connection limit.
const MAX_CONNECTIONS: u32 = 3;

static SWEPT: AtomicBool = AtomicBool::new(false);

/// How many schemas one test process migrates or drops at a time. Each of
/// those transactions locks every object of a schema (about 350), and the
/// server's lock table is shared by every connection: with PostgreSQL's
/// defaults (64 locks per transaction, 100 connections) a dozen at once
/// can exhaust it ("out of shared memory") on a machine with many cores.
const SCHEMA_WORK: usize = 4;
static SCHEMA_GATE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(SCHEMA_WORK);

/// The parsed `RUSTPOST_TEST_POSTGRES_URL`. Panics if it is missing or
/// malformed.
pub fn base_options() -> PgConnectOptions {
    let Ok(url) = std::env::var(URL_VAR) else {
        panic!(
            "{URL_VAR} is not set. This test needs PostgreSQL: point it at a \
             database the tests may use, for example \
             {URL_VAR}=postgres://rustpost:rustpost@127.0.0.1:5432/rustpost_test \
             (each test creates and drops a schema of its own there)."
        );
    };
    url.parse()
        .unwrap_or_else(|error| panic!("{URL_VAR} is not a PostgreSQL URL: {error}"))
}

/// A migrated, empty store in a new schema, dropped with the store.
pub async fn store() -> PostgresStore {
    let base = base_options();
    let mut admin = base
        .connect()
        .await
        .unwrap_or_else(|error| panic!("cannot connect to {URL_VAR}: {error}"));
    if !SWEPT.swap(true, Ordering::SeqCst) {
        let _gate = SCHEMA_GATE
            .acquire()
            .await
            .expect("the gate is never closed");
        sweep(&mut admin).await;
    }
    let name = format!(
        "{PREFIX}{}_{}",
        now().as_secs(),
        uuid::Uuid::now_v7().simple()
    );
    sqlx::raw_sql(AssertSqlSafe(format!("CREATE SCHEMA {name}")))
        .execute(&mut admin)
        .await
        .unwrap_or_else(|error| panic!("cannot create schema {name}: {error}"));
    let _ = admin.close().await;

    // From here on, a panic drops the schema again.
    let schema = Schema { base, name };
    let gate = SCHEMA_GATE
        .acquire()
        .await
        .expect("the gate is never closed");
    let mut store = PostgresStore::connect(schema.options(), MAX_CONNECTIONS, false)
        .await
        .unwrap_or_else(|error| panic!("cannot open a store in {}: {error}", schema.name));
    drop(gate);
    store.schema = Some(schema);
    store
}

/// Like [`store`], with a URL that names the same schema, for code that
/// opens the database itself from a URL (the setup wizard's tests). The
/// schema still goes when the store does.
pub async fn store_and_url() -> (PostgresStore, String) {
    let store = store().await;
    let url = std::env::var(URL_VAR).unwrap_or_default();
    let name = store
        .schema
        .as_ref()
        .map(|s| s.name.clone())
        .unwrap_or_default();
    let separator = if url.contains('?') { '&' } else { '?' };
    (
        store,
        format!("{url}{separator}options[search_path]={name}"),
    )
}

impl PostgresStore {
    /// Makes every later query fail, as when the database goes away.
    pub async fn disconnect(&self) {
        self.pool.close().await;
    }

    /// Makes the newest migration look not applied, as after installing a
    /// newer version that has not started yet.
    pub async fn forget_newest_migration(&self) {
        sqlx::query(
            "DELETE FROM _sqlx_migrations \
             WHERE version = (SELECT max(version) FROM _sqlx_migrations)",
        )
        .execute(&self.pool)
        .await
        .expect("the store is migrated");
    }

    /// Opens the same schema again, as a restarted node would. The copy
    /// does not own the schema: it goes when the original store does.
    pub async fn reopen(&self) -> rp_store::Result<PostgresStore> {
        let schema = self
            .schema
            .as_ref()
            .expect("reopen is for stores made by testing::store");
        PostgresStore::connect(schema.options(), MAX_CONNECTIONS, false).await
    }

    /// Runs `sql` in the store's schema, for a test that makes the
    /// database fail at one chosen step (a trigger that raises, say).
    pub async fn execute_sql(&self, sql: &str) {
        let schema = self
            .schema
            .as_ref()
            .expect("execute_sql is for stores made by testing::store");
        let mut conn = schema
            .options()
            .connect()
            .await
            .unwrap_or_else(|error| panic!("cannot connect to {}: {error}", schema.name));
        sqlx::raw_sql(AssertSqlSafe(sql.to_owned()))
            .execute(&mut conn)
            .await
            .unwrap_or_else(|error| panic!("{sql}: {error}"));
        let _ = conn.close().await;
    }

    /// A connection of its own to the store's schema, inside a transaction
    /// that the test commits: for holding locks at a chosen step.
    #[cfg(test)]
    pub(crate) async fn begin_alone(&self) -> sqlx::PgConnection {
        let schema = self
            .schema
            .as_ref()
            .expect("begin_alone is for stores made by testing::store");
        let mut conn = schema
            .options()
            .connect()
            .await
            .unwrap_or_else(|error| panic!("cannot connect to {}: {error}", schema.name));
        sqlx::raw_sql("BEGIN").execute(&mut conn).await.unwrap();
        conn
    }

    /// Makes every password check fail to run, as with the database down,
    /// or work again.
    pub async fn break_logins(&self, broken: bool) {
        let sql = if broken {
            "ALTER TABLE credential RENAME TO credential_unavailable"
        } else {
            "ALTER TABLE credential_unavailable RENAME TO credential"
        };
        sqlx::raw_sql(sql).execute(&self.pool).await.unwrap();
    }

    /// Makes every password check wait, as with a database that hangs, until
    /// what this returns is dropped.
    pub async fn hang_logins(&self) -> impl Send + use<> {
        let mut tx = self.pool.begin().await.unwrap();
        sqlx::raw_sql("LOCK TABLE credential IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx
    }

    /// Makes every read and write of the server settings fail, or work
    /// again.
    pub async fn break_server_settings(&self, broken: bool) {
        let sql = if broken {
            "ALTER TABLE server_settings RENAME TO server_settings_unavailable"
        } else {
            "ALTER TABLE server_settings_unavailable RENAME TO server_settings"
        };
        sqlx::raw_sql(sql).execute(&self.pool).await.unwrap();
    }

    /// Puts an earlier state of the server settings back, as a database
    /// restored from a copy does.
    pub async fn restore_server_settings(&self, copy: &rp_store::ServerSettingsRecord) {
        sqlx::query("UPDATE server_settings SET document = $1, revision = $2, updated_at = $3")
            .bind(&copy.document)
            .bind(copy.revision)
            .bind(copy.updated_at)
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// Makes every read and write of the branding fail from now on.
    pub async fn break_branding(&self) {
        sqlx::raw_sql("ALTER TABLE branding RENAME TO branding_unavailable")
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// Locks the branding against every read, as a database in trouble
    /// would hold them, until the answer is dropped.
    pub async fn hold_branding(&self) -> sqlx::Transaction<'static, sqlx::Postgres> {
        let mut tx = self.pool.begin().await.unwrap();
        sqlx::raw_sql("LOCK TABLE branding, branding_image IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await
            .unwrap();
        tx
    }

    /// Makes every read and write of attachment policies fail from now on,
    /// as they would with the database down: for the temporary failures
    /// of docs/attachments.md.
    pub async fn break_attachment_policies(&self) {
        sqlx::raw_sql("ALTER TABLE attachment_policy RENAME TO attachment_policy_unavailable")
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// Takes the lock of an account's row on a connection of its own and
    /// keeps it (see [`HeldAccount`]).
    pub async fn hold_account(&self, account: AccountId) -> HeldAccount {
        let schema = self
            .schema
            .as_ref()
            .expect("hold_account is for stores made by testing::store");
        let mut conn = schema
            .options()
            .connect()
            .await
            .unwrap_or_else(|error| panic!("cannot connect to {}: {error}", schema.name));
        sqlx::raw_sql("BEGIN").execute(&mut conn).await.unwrap();
        crate::ops::lock_account(&mut conn, account).await.unwrap();
        HeldAccount { conn, account }
    }

    /// Takes the lock of a domain's stored attachment policy on a
    /// connection of its own and keeps it, so that a save of the policy
    /// waits (see [`HeldAttachmentPolicy`]).
    pub async fn hold_attachment_policy(&self, domain: &str) -> HeldAttachmentPolicy {
        let schema = self
            .schema
            .as_ref()
            .expect("hold_attachment_policy is for stores made by testing::store");
        let mut conn = schema
            .options()
            .connect()
            .await
            .unwrap_or_else(|error| panic!("cannot connect to {}: {error}", schema.name));
        sqlx::raw_sql("BEGIN").execute(&mut conn).await.unwrap();
        sqlx::query("SELECT domain FROM attachment_policy WHERE domain = $1 FOR UPDATE")
            .bind(domain)
            .fetch_one(&mut conn)
            .await
            .unwrap();
        HeldAttachmentPolicy {
            conn,
            domain: domain.to_owned(),
        }
    }

    /// Takes the lock of a stored OAuth client's row on a connection of
    /// its own and keeps it, as a save of its document does while it runs
    /// (see [`HeldOauthClient`]).
    pub async fn hold_oauth_client(&self, id: &str) -> HeldOauthClient {
        let schema = self
            .schema
            .as_ref()
            .expect("hold_oauth_client is for stores made by testing::store");
        let mut conn = schema
            .options()
            .connect()
            .await
            .unwrap_or_else(|error| panic!("cannot connect to {}: {error}", schema.name));
        sqlx::raw_sql("BEGIN").execute(&mut conn).await.unwrap();
        let version: i64 =
            sqlx::query_scalar("SELECT version FROM oauth_client WHERE id = $1 FOR UPDATE")
                .bind(id)
                .fetch_one(&mut conn)
                .await
                .unwrap();
        HeldOauthClient {
            conn,
            id: id.to_owned(),
            version,
        }
    }
}

impl PostgresStore {
    /// Stores a metadata client (if it is not there) and a grant of it to
    /// `account`, without the authorization flow: for tests that need a
    /// live grant, such as writing notes (docs/virtual-folders.md).
    pub async fn insert_grant(&self, account: AccountId, client_id: &str, name: &str, grant: &str) {
        sqlx::query(
            "INSERT INTO oauth_client (id, kind, name, uri, redirect_uris, auth_method, \
             secret_hash, created_at) \
             VALUES ($1, 'metadata', $2, NULL, '[]', 'none', NULL, 0) ON CONFLICT (id) DO NOTHING",
        )
        .bind(client_id)
        .bind(name)
        .execute(&self.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO oauth_grant (id, account_id, client_id, scope, resource, created_at, \
             expires_at) VALUES ($1, $2, $3, 'folders:write', 'https://mail.example.org/mcp', 0, \
             9223372036854775807)",
        )
        .bind(grant)
        .bind(account.to_string())
        .bind(client_id)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// An upload under way, stopped before it commits: the settings row
    /// made or changed (source `uploaded`, a new epoch) on a connection of
    /// its own, with its locks held (see [`HeldSettings`]).
    pub async fn hold_upload(&self) -> HeldSettings {
        let schema = self
            .schema
            .as_ref()
            .expect("hold_upload is for stores made by testing::store");
        let mut conn = schema
            .options()
            .connect()
            .await
            .unwrap_or_else(|error| panic!("cannot connect to {}: {error}", schema.name));
        sqlx::raw_sql("BEGIN").execute(&mut conn).await.unwrap();
        crate::tls::hold_upload(&mut conn).await.unwrap();
        HeldSettings { conn }
    }

    /// Takes the OAuth token table for itself on a connection of its own
    /// and keeps it (see [`HeldTable`]): a lookup of a token waits.
    pub async fn hold_oauth_tokens(&self) -> HeldTable {
        self.hold_table("oauth_token").await
    }

    /// The same for the OAuth client table: a lookup of a client waits.
    pub async fn hold_oauth_clients(&self) -> HeldTable {
        self.hold_table("oauth_client").await
    }

    /// The same for the server settings: a read and a save wait.
    pub async fn hold_server_settings(&self) -> HeldTable {
        self.hold_table("server_settings").await
    }

    async fn hold_table(&self, table: &'static str) -> HeldTable {
        let schema = self
            .schema
            .as_ref()
            .expect("hold_table is for stores made by testing::store");
        let mut conn = schema
            .options()
            .connect()
            .await
            .unwrap_or_else(|error| panic!("cannot connect to {}: {error}", schema.name));
        let sql = format!("BEGIN; LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE");
        sqlx::raw_sql(AssertSqlSafe(sql))
            .execute(&mut conn)
            .await
            .unwrap();
        HeldTable { conn }
    }
}

/// A settings change stopped before its commit: what needs the settings
/// waits here, as it would for an upload on another node.
pub struct HeldSettings {
    conn: sqlx::PgConnection,
}

impl HeldSettings {
    /// Returns once another connection waits for the held settings.
    /// Panics after ten seconds.
    pub async fn wait_for_waiter(&mut self) {
        wait_for_waiter(&mut self.conn, "nothing waited for the settings").await;
    }

    /// Commits the change and lets the waiting one go on.
    pub async fn commit(mut self) {
        sqlx::raw_sql("COMMIT")
            .execute(&mut self.conn)
            .await
            .unwrap();
        let _ = self.conn.close().await;
    }
}

/// A table locked against every reader. A lookup in it waits here, as it
/// waits for a database connection on a busy server; the test can then
/// move the clock while it waits, which is otherwise a matter of luck.
pub struct HeldTable {
    conn: sqlx::PgConnection,
}

impl HeldTable {
    /// Returns once another connection waits for the table. Panics after
    /// ten seconds.
    pub async fn wait_for_waiter(&mut self) {
        wait_for_waiter(&mut self.conn, "nothing waited for the table").await;
    }

    /// Lets the waiting lookup go on.
    pub async fn release(mut self) {
        sqlx::raw_sql("COMMIT")
            .execute(&mut self.conn)
            .await
            .unwrap();
        let _ = self.conn.close().await;
    }
}

/// How many backends of the same test store wait for a lock `conn` holds.
pub(crate) async fn waiters_of_this_store(conn: &mut sqlx::PgConnection) -> i64 {
    // `pg_locks` is read afresh each time; `pg_stat_activity` only after
    // the transaction's snapshot of it is cleared.
    sqlx::query("SELECT pg_stat_clear_snapshot()")
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid \
         WHERE NOT l.granted AND pg_backend_pid() = ANY(pg_blocking_pids(l.pid)) \
         AND a.application_name = current_setting('application_name')",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap()
}

/// Returns once another connection of the same test store waits for a
/// lock `conn` holds. Panics after ten seconds, saying `what` never came.
/// Advisory locks are database-wide, so a backend of another test may wait
/// for one too: only backends with this store's `application_name` count.
pub(crate) async fn wait_for_waiter(conn: &mut sqlx::PgConnection, what: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        if waiters_of_this_store(conn).await > 0 {
            return;
        }
        assert!(std::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// A save of an OAuth client's document, stopped while it holds the row.
/// A transaction that needs the row waits here; the test then saves a new
/// copy over the held one, as a refresh on another node would, at exactly
/// that point.
pub struct HeldOauthClient {
    conn: sqlx::PgConnection,
    id: String,
    version: i64,
}

impl HeldOauthClient {
    /// Returns once another connection waits for the row. Panics after
    /// ten seconds.
    pub async fn wait_for_waiter(&mut self) {
        wait_for_waiter(&mut self.conn, "nothing waited for the client's row").await;
    }

    /// Saves `client` over the held copy, as a refresh of its document
    /// does, and lets the waiting transaction go on.
    pub async fn save(mut self, client: rp_store::OauthClient) {
        crate::oauth::save_metadata_client(&mut self.conn, client, Some(self.version))
            .await
            .unwrap()
            .expect("the held client is stored");
        self.commit().await;
    }

    /// Deletes the held client, as the cleanup does with one no grant
    /// refers to, and lets the waiting transaction go on.
    pub async fn delete(mut self) {
        sqlx::query("DELETE FROM oauth_client WHERE id = $1")
            .bind(&self.id)
            .execute(&mut self.conn)
            .await
            .unwrap();
        self.commit().await;
    }

    async fn commit(mut self) {
        sqlx::raw_sql("COMMIT")
            .execute(&mut self.conn)
            .await
            .unwrap();
        let _ = self.conn.close().await;
    }
}

/// Another session's change to an account, stopped at its start. Every
/// change to an account's mail takes the account's row lock first, so a
/// command that has looked a mailbox up waits here when it goes on to
/// change anything. The test can then change the account under it, as
/// another session would, at exactly that point: a race that is otherwise
/// a matter of luck.
pub struct HeldAccount {
    conn: sqlx::PgConnection,
    account: AccountId,
}

impl HeldAccount {
    /// Returns once another connection waits for the lock: the command
    /// under test got that far. Panics after ten seconds.
    pub async fn wait_for_waiter(&mut self) {
        wait_for_waiter(&mut self.conn, "nothing waited for the account's lock").await;
    }

    /// Lets the waiting change go on, having changed nothing.
    pub async fn release(mut self) {
        sqlx::raw_sql("COMMIT")
            .execute(&mut self.conn)
            .await
            .unwrap();
        let _ = self.conn.close().await;
    }

    /// Changes an email, as an `Email/set` or STORE of another session
    /// does, and lets the waiting change go on.
    pub async fn update_email(mut self, email: rp_core::EmailId, change: rp_store::EmailChange) {
        crate::ops::update_email(&mut self.conn, self.account, email, change)
            .await
            .unwrap();
        sqlx::raw_sql("COMMIT")
            .execute(&mut self.conn)
            .await
            .unwrap();
        let _ = self.conn.close().await;
    }

    /// Destroys a mailbox with its mail, as a DELETE from another session
    /// does, and lets the waiting change go on.
    pub async fn destroy_mailbox(mut self, mailbox: MailboxId) {
        // IMAP's DELETE keeps a subscribed name subscribed.
        crate::ops::destroy_mailbox(&mut self.conn, self.account, mailbox, true, true)
            .await
            .unwrap();
        sqlx::raw_sql("COMMIT")
            .execute(&mut self.conn)
            .await
            .unwrap();
        let _ = self.conn.close().await;
    }

    /// Replaces the account's password hash, as an administrator's reset
    /// does (ending its sessions), and lets the waiting change go on.
    pub async fn change_password(mut self, password_hash: String) {
        let update = rp_store::AccountUpdate {
            password_hash: Some(password_hash),
            ..Default::default()
        };
        crate::ops::update_account(&mut self.conn, self.account, update)
            .await
            .unwrap();
        sqlx::raw_sql("COMMIT")
            .execute(&mut self.conn)
            .await
            .unwrap();
        let _ = self.conn.close().await;
    }
}

/// Drops the schemas of test processes that died.
async fn sweep(admin: &mut sqlx::PgConnection) {
    let rows = sqlx::query("SELECT nspname FROM pg_namespace WHERE nspname LIKE 'rp\\_test\\_%'")
        .fetch_all(&mut *admin)
        .await
        .unwrap_or_default();
    let cutoff = now().saturating_sub(STALE).as_secs();
    for row in rows {
        let Ok(name) = row.try_get::<String, _>(0) else {
            continue;
        };
        let created = name
            .strip_prefix(PREFIX)
            .and_then(|rest| rest.split('_').next())
            .and_then(|secs| secs.parse::<u64>().ok());
        if created.is_some_and(|created| created < cutoff) {
            let _ = sqlx::raw_sql(AssertSqlSafe(format!(
                "DROP SCHEMA IF EXISTS {name} CASCADE"
            )))
            .execute(&mut *admin)
            .await;
        }
    }
}

fn now() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// A test store's schema. Dropping it drops the schema and everything in it.
pub(crate) struct Schema {
    base: PgConnectOptions,
    name: String,
}

impl Schema {
    /// Every connection of the schema's store is named after it, so that
    /// [`wait_for_waiter`] counts only this test's backends.
    fn options(&self) -> PgConnectOptions {
        self.base
            .clone()
            .options([("search_path", &self.name)])
            .application_name(&self.name)
    }
}

impl Drop for Schema {
    fn drop(&mut self) {
        let (base, name) = (self.base.clone(), self.name.clone());
        // Drop cannot await, and the test's runtime may be shutting down,
        // so a thread of its own with a runtime of its own does the work.
        let dropped = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(async {
                let _gate = SCHEMA_GATE.acquire().await.map_err(|e| e.to_string())?;
                let mut conn = base.connect().await.map_err(|e| e.to_string())?;
                // Never hang a test run on a lock; a schema left behind is
                // swept by a later run.
                sqlx::raw_sql(AssertSqlSafe(format!(
                    "SET lock_timeout = '10s'; DROP SCHEMA IF EXISTS {name} CASCADE"
                )))
                .execute(&mut conn)
                .await
                .map_err(|e| e.to_string())?;
                conn.close().await.map_err(|e| e.to_string())
            })
        })
        .join();
        match dropped {
            Ok(Ok(())) => {}
            Ok(Err(error)) => eprintln!("could not drop test schema {}: {error}", self.name),
            Err(_) => eprintln!("could not drop test schema {}", self.name),
        }
    }
}

/// A domain's attachment policy, its row locked: a save of it waits here,
/// after it looked the domain up, until the test deletes the domain.
pub struct HeldAttachmentPolicy {
    conn: sqlx::PgConnection,
    domain: String,
}

impl HeldAttachmentPolicy {
    /// Returns once another connection waits for the row. Panics after
    /// ten seconds.
    pub async fn wait_for_waiter(&mut self) {
        wait_for_waiter(&mut self.conn, "nothing waited for the policy's row").await;
    }

    /// Deletes the domain with its policy, as an administrator does, and
    /// lets the waiting save go on.
    pub async fn delete_domain(mut self) {
        crate::ops::delete_domain(&mut self.conn, self.domain.clone())
            .await
            .unwrap();
        sqlx::raw_sql("COMMIT")
            .execute(&mut self.conn)
            .await
            .unwrap();
        let _ = self.conn.close().await;
    }
}
