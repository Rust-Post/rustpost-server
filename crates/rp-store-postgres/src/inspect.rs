//! Opening the database to look at it, for `rustpost doctor`
//! (docs/doctor.md): no migration runs and nothing can be written.

use crate::{PostgresStore, map_err};
use rp_store::{Result, StoreError};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions, Connection, PgConnection, PgPool, Row};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Where the database's schema stands against this binary's migrations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchemaState {
    /// Migrations this binary has.
    pub known: usize,
    /// Not applied yet; `serve` applies them when it starts.
    pub pending: Vec<i64>,
    /// Applied by a newer version of RustPost; this one refuses to start.
    pub newer: Vec<i64>,
    /// Applied with other contents, or left half done; this version
    /// refuses to start.
    pub damaged: Vec<i64>,
}

impl SchemaState {
    /// Whether this binary can read the tables.
    pub fn is_current(&self) -> bool {
        self.pending.is_empty() && self.newer.is_empty() && self.damaged.is_empty()
    }
}

#[derive(Clone, Debug)]
pub struct Inspection {
    /// The PostgreSQL version, such as `17.2`.
    pub server_version: String,
    /// How many seconds this host's clock is ahead of the database's,
    /// negative when behind. The time the question took does not count.
    pub clock_ahead: i64,
    pub schema: SchemaState,
}

impl PostgresStore {
    /// Connects without applying migrations. Every transaction of the store
    /// is read-only, by PostgreSQL's own setting, so a write fails instead
    /// of changing anything. Its methods only work when the schema
    /// [`SchemaState::is_current`].
    pub async fn inspect(url: &str) -> Result<(Self, Inspection)> {
        let options: PgConnectOptions = url.parse().map_err(map_err)?;
        Self::inspect_with(options.options([(READ_ONLY, "on")])).await
    }

    async fn inspect_with(options: PgConnectOptions) -> Result<(Self, Inspection)> {
        // One plain connection first: the pool would retry a refused
        // connection and then only say that it timed out.
        let mut connection = options.connect().await.map_err(map_err)?;
        require_read_only(&mut connection).await.map_err(map_err)?;
        let before = unix_now();
        let row = sqlx::query(
            "SELECT current_setting('server_version'), \
             floor(extract(epoch FROM clock_timestamp()))::bigint, \
             to_regclass('_sqlx_migrations') IS NOT NULL",
        )
        .fetch_one(&mut connection)
        .await
        .map_err(map_err)?;
        let clock_ahead = ahead(before, row.try_get(1).map_err(map_err)?, unix_now());
        let migrated: bool = row.try_get(2).map_err(map_err)?;
        let applied = if migrated {
            sqlx::query("SELECT version, success, checksum FROM _sqlx_migrations")
                .fetch_all(&mut connection)
                .await
                .map_err(map_err)?
                .iter()
                .map(|row| Ok((row.try_get(0)?, (row.try_get(1)?, row.try_get(2)?))))
                .collect::<std::result::Result<BTreeMap<i64, (bool, Vec<u8>)>, sqlx::Error>>()
                .map_err(map_err)?
        } else {
            BTreeMap::new()
        };
        let inspection = Inspection {
            server_version: row.try_get(0).map_err(map_err)?,
            clock_ahead,
            schema: compare(applied),
        };
        connection
            .close()
            .await
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let pool = pool(options);
        Ok((
            Self {
                // Not `branding::pool`: its connections may write.
                branding_pool: pool.clone(),
                pool,
                #[cfg(any(test, feature = "test-support"))]
                schema: None,
            },
            inspection,
        ))
    }
}

const READ_ONLY: &str = "default_transaction_read_only";

/// The pool of an inspected store. Every connection has to say that it is
/// read-only: a pooler may drop the setting it was opened with.
fn pool(options: PgConnectOptions) -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(10))
        .after_connect(|connection, _| Box::pin(require_read_only(connection)))
        .connect_lazy_with(options)
}

async fn require_read_only(connection: &mut PgConnection) -> sqlx::Result<()> {
    let on: String = sqlx::query_scalar("SELECT current_setting($1)")
        .bind(READ_ONLY)
        .fetch_one(connection)
        .await?;
    if on == "on" {
        Ok(())
    } else {
        Err(sqlx::Error::Protocol(format!(
            "the startup parameter {READ_ONLY} was dropped on the way"
        )))
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

/// The least difference that explains a database that said `database` at
/// some moment between `before` and `after`.
fn ahead(before: i64, database: i64, after: i64) -> i64 {
    if database < before {
        before - database
    } else {
        (after - database).min(0)
    }
}

fn compare(mut applied: BTreeMap<i64, (bool, Vec<u8>)>) -> SchemaState {
    let mut state = SchemaState::default();
    for migration in sqlx::migrate!("./migrations").iter() {
        state.known += 1;
        match applied.remove(&migration.version) {
            None => state.pending.push(migration.version),
            Some((success, checksum)) => {
                if !success || checksum != *migration.checksum {
                    state.damaged.push(migration.version);
                }
            }
        }
    }
    state.newer = applied.into_keys().collect();
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;
    use rp_store::Store;

    #[tokio::test]
    async fn a_migrated_database_is_current_and_cannot_be_written() {
        let (store, url) = testing::store_and_url().await;
        store.create_domain("example.org").await.unwrap();
        let (inspected, found) = PostgresStore::inspect(&url).await.unwrap();
        assert!(found.schema.is_current(), "{:?}", found.schema);
        assert!(found.schema.known > 30);
        assert!(found.clock_ahead.abs() < 60);
        assert!(inspected.domain_exists("example.org").await.unwrap());
        let refused = inspected.create_domain("example.net").await.unwrap_err();
        assert!(refused.to_string().contains("read-only"), "{refused}");
        assert!(!store.domain_exists("example.net").await.unwrap());
    }

    /// A pooler that drops the setting: nothing may be read or written.
    #[tokio::test]
    async fn a_connection_that_is_not_read_only_is_refused() {
        let (_store, url) = testing::store_and_url().await;
        let options: PgConnectOptions = url.parse().unwrap();
        let refused = PostgresStore::inspect_with(options.clone()).await;
        let error = refused.err().unwrap().to_string();
        assert!(error.contains("startup parameter"), "{error}");
        assert!(pool(options.clone()).acquire().await.is_err());
        let read_only = options.options([(READ_ONLY, "on")]);
        assert!(pool(read_only).acquire().await.is_ok());
    }

    #[test]
    fn the_time_a_question_takes_is_no_clock_difference() {
        assert_eq!(ahead(100, 100, 100), 0);
        assert_eq!(ahead(100, 103, 120), 0);
        assert_eq!(ahead(100, 90, 120), 10);
        assert_eq!(ahead(100, 130, 120), -10);
    }

    #[tokio::test]
    async fn pending_newer_and_damaged_migrations_are_told_apart() {
        let (store, url) = testing::store_and_url().await;
        for change in [
            "DELETE FROM _sqlx_migrations WHERE version = 36",
            "UPDATE _sqlx_migrations SET success = false WHERE version = 1",
            "UPDATE _sqlx_migrations SET checksum = '\\x00' WHERE version = 2",
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, \
             execution_time) VALUES (999999, 'later', true, '\\x00', 0)",
        ] {
            sqlx::query(change).execute(&store.pool).await.unwrap();
        }
        let (_, found) = PostgresStore::inspect(&url).await.unwrap();
        assert_eq!(found.schema.pending, [36]);
        assert_eq!(found.schema.damaged, [1, 2]);
        assert_eq!(found.schema.newer, [999_999]);
        assert!(!found.schema.is_current());
    }

    #[tokio::test]
    async fn an_empty_database_stays_empty() {
        let (store, url) = testing::store_and_url().await;
        sqlx::query("DROP TABLE _sqlx_migrations")
            .execute(&store.pool)
            .await
            .unwrap();
        let (_, found) = PostgresStore::inspect(&url).await.unwrap();
        assert_eq!(found.schema.pending.len(), found.schema.known);
        let made: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(&store.pool)
            .await
            .unwrap();
        assert!(!made, "looking must not create the migrations table");
    }
}
