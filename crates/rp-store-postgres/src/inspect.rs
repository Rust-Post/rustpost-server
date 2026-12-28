//! Opening the database to look at it, for `rustpost doctor`
//! (docs/doctor.md): no migration runs and nothing can be written.

use crate::{PostgresStore, map_err};
use rp_store::{Result, StoreError};
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{ConnectOptions, Connection, Row};
use std::collections::BTreeMap;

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
    /// The database's clock, Unix seconds.
    pub now: i64,
    pub schema: SchemaState,
}

impl PostgresStore {
    /// Connects without applying migrations. Every transaction of the store
    /// is read-only, by PostgreSQL's own setting, so a write fails instead
    /// of changing anything. Its methods only work when the schema
    /// [`SchemaState::is_current`].
    pub async fn inspect(url: &str) -> Result<(Self, Inspection)> {
        let options: PgConnectOptions = url.parse().map_err(map_err)?;
        let options = options.options([("default_transaction_read_only", "on")]);
        // One plain connection first: the pool would retry a refused
        // connection and then only say that it timed out.
        let mut connection = options.connect().await.map_err(map_err)?;
        let row = sqlx::query(
            "SELECT current_setting('server_version'), \
             floor(extract(epoch FROM clock_timestamp()))::bigint, \
             to_regclass('_sqlx_migrations') IS NOT NULL",
        )
        .fetch_one(&mut connection)
        .await
        .map_err(map_err)?;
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
            now: row.try_get(1).map_err(map_err)?,
            schema: compare(applied),
        };
        connection
            .close()
            .await
            .map_err(|error| StoreError::Backend(error.to_string()))?;
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect_lazy_with(options);
        Ok((
            Self {
                pool,
                #[cfg(any(test, feature = "test-support"))]
                schema: None,
            },
            inspection,
        ))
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
        assert!(inspected.domain_exists("example.org").await.unwrap());
        let refused = inspected.create_domain("example.net").await.unwrap_err();
        assert!(refused.to_string().contains("read-only"), "{refused}");
        assert!(!store.domain_exists("example.net").await.unwrap());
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
