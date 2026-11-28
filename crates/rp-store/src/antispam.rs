//! Antispam configuration rows (docs/admin-api.md, "Antispam") and the SQL
//! both backends share for them.
//!
//! The store keeps what the administrator saved and nothing else: what a
//! zone or an action means is `rp-antispam`'s business, and validation is
//! `rp-mail`'s. Every change bumps one revision counter, so a node can ask
//! "did anything change?" with a single-row read.

/// The single settings row.
#[derive(Clone, Debug, PartialEq)]
pub struct AntispamSettingsRecord {
    /// False until an administrator saves something. Until then the other
    /// fields are placeholders and the configuration file applies.
    pub saved: bool,
    /// Grows with every change to any antispam table.
    pub revision: i64,
    pub enabled: bool,
    pub junk_threshold: f64,
    pub reject_threshold: f64,
    /// Weights that were saved, by signal name, sorted by name.
    pub weights: Vec<(String, f64)>,
    pub updated_at: i64,
}

/// New values for the settings row. `weights` replaces all saved weights.
#[derive(Clone, Debug, PartialEq)]
pub struct AntispamSettingsUpdate {
    pub enabled: bool,
    pub junk_threshold: f64,
    pub reject_threshold: f64,
    pub weights: Vec<(String, f64)>,
    pub now: i64,
}

/// One return-code rule of a blocklist: answers from `first` to `last`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntispamCodeRecord {
    pub first: String,
    pub last: String,
    pub meaning: String,
}

/// How a blocklist stood when it was last tested or seen refusing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntispamHealthRecord {
    pub status: String,
    /// The 127.255.255.x answer of a refusal.
    pub answer: Option<String>,
    /// `test` or `traffic`.
    pub source: String,
    pub at: i64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct AntispamBlocklistRecord {
    pub id: String,
    pub name: String,
    /// `ip` or `domain`.
    pub kind: String,
    pub preset: Option<String>,
    /// Unique among blocklists.
    pub zone: String,
    pub dqs_key: Option<String>,
    pub enabled: bool,
    pub ipv6: bool,
    /// `reject`, `junk` or `score`.
    pub action: String,
    pub weight: f64,
    pub codes: Vec<AntispamCodeRecord>,
    pub created_at: i64,
    pub health: Option<AntispamHealthRecord>,
}

/// One allowed or blocked sender. `(kind, value)` is unique across both
/// lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AntispamSenderRecord {
    pub id: String,
    /// `allow` or `block`.
    pub list: String,
    /// `address`, `domain` or `ip`.
    pub kind: String,
    pub value: String,
    /// `reject` or `junk` for a blocked sender.
    pub action: Option<String>,
    pub note: String,
    pub created_at: i64,
}

/// What the configuration file says, to start the database from.
#[derive(Clone, Debug, PartialEq)]
pub struct AntispamSeed {
    pub settings: AntispamSettingsUpdate,
    pub blocklists: Vec<AntispamBlocklistRecord>,
}

pub const CONFLICT_ANTISPAM_ZONE: &str = "antispam blocklist zone taken";
pub const CONFLICT_ANTISPAM_SENDER: &str = "antispam sender duplicate";

/// Generates the antispam operations for one sqlx backend; invoked by
/// [`define_sql_ops`](crate::define_sql_ops). Every statement is valid on
/// both SQLite and PostgreSQL.
#[macro_export]
macro_rules! define_antispam_sql_ops {
    ($conn:ty, $row:ty) => {
        pub(crate) mod antispam_ops {
            use super::map_err;
            use rp_store::{
                AntispamBlocklistRecord, AntispamCodeRecord, AntispamHealthRecord, AntispamSeed,
                AntispamSenderRecord, AntispamSettingsRecord, AntispamSettingsUpdate,
                CONFLICT_ANTISPAM_SENDER, CONFLICT_ANTISPAM_ZONE, Result, StoreError,
            };
            use sqlx::Row;

            type Conn = $conn;

            /// A unique index said no: the caller's duplicate, by name.
            fn duplicate(error: StoreError, conflict: &'static str) -> StoreError {
                match error {
                    StoreError::Conflict(_) => StoreError::Conflict(conflict),
                    other => other,
                }
            }

            async fn bump(conn: &mut Conn) -> Result<()> {
                sqlx::query("UPDATE antispam_settings SET revision = revision + 1 WHERE id = 1")
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                Ok(())
            }

            pub async fn revision(conn: &mut Conn) -> Result<i64> {
                sqlx::query_scalar("SELECT revision FROM antispam_settings WHERE id = 1")
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(map_err)
            }

            pub async fn settings(conn: &mut Conn) -> Result<AntispamSettingsRecord> {
                let row = sqlx::query(
                    "SELECT saved, revision, enabled, junk_threshold, reject_threshold, \
                     updated_at FROM antispam_settings WHERE id = 1",
                )
                .fetch_one(&mut *conn)
                .await
                .map_err(map_err)?;
                let weights = sqlx::query("SELECT signal, weight FROM antispam_weight ORDER BY signal")
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .iter()
                    .map(|row: &$row| {
                        Ok((
                            row.try_get("signal").map_err(map_err)?,
                            row.try_get("weight").map_err(map_err)?,
                        ))
                    })
                    .collect::<Result<Vec<(String, f64)>>>()?;
                Ok(AntispamSettingsRecord {
                    saved: row.try_get::<i64, _>("saved").map_err(map_err)? != 0,
                    revision: row.try_get("revision").map_err(map_err)?,
                    enabled: row.try_get::<i64, _>("enabled").map_err(map_err)? != 0,
                    junk_threshold: row.try_get("junk_threshold").map_err(map_err)?,
                    reject_threshold: row.try_get("reject_threshold").map_err(map_err)?,
                    weights,
                    updated_at: row.try_get("updated_at").map_err(map_err)?,
                })
            }

            async fn write_weights(conn: &mut Conn, weights: &[(String, f64)]) -> Result<()> {
                sqlx::query("DELETE FROM antispam_weight")
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                for (signal, weight) in weights {
                    sqlx::query("INSERT INTO antispam_weight (signal, weight) VALUES ($1, $2)")
                        .bind(signal)
                        .bind(weight)
                        .execute(&mut *conn)
                        .await
                        .map_err(map_err)?;
                }
                Ok(())
            }

            /// Claims the settings row for the database, once. The UPDATE
            /// only matches while nothing was saved, so of two nodes
            /// seeding at once one writes and the other finds it done.
            pub async fn seed(conn: &mut Conn, seed: AntispamSeed) -> Result<bool> {
                let claimed = sqlx::query(
                    "UPDATE antispam_settings SET saved = 1, revision = revision + 1, \
                     enabled = $1, junk_threshold = $2, reject_threshold = $3, updated_at = $4 \
                     WHERE id = 1 AND saved = 0",
                )
                .bind(i64::from(seed.settings.enabled))
                .bind(seed.settings.junk_threshold)
                .bind(seed.settings.reject_threshold)
                .bind(seed.settings.now)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?
                .rows_affected();
                if claimed == 0 {
                    return Ok(false);
                }
                write_weights(conn, &seed.settings.weights).await?;
                for blocklist in &seed.blocklists {
                    insert_blocklist(conn, blocklist).await?;
                }
                Ok(true)
            }

            pub async fn update_settings(
                conn: &mut Conn,
                update: AntispamSettingsUpdate,
            ) -> Result<()> {
                sqlx::query(
                    "UPDATE antispam_settings SET saved = 1, revision = revision + 1, \
                     enabled = $1, junk_threshold = $2, reject_threshold = $3, updated_at = $4 \
                     WHERE id = 1",
                )
                .bind(i64::from(update.enabled))
                .bind(update.junk_threshold)
                .bind(update.reject_threshold)
                .bind(update.now)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?;
                write_weights(conn, &update.weights).await
            }

            pub async fn blocklists(conn: &mut Conn) -> Result<Vec<AntispamBlocklistRecord>> {
                let codes = sqlx::query(
                    "SELECT blocklist_id, first_code, last_code, meaning \
                     FROM antispam_blocklist_code ORDER BY blocklist_id, seq",
                )
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(|row: &$row| {
                    Ok((
                        row.try_get("blocklist_id").map_err(map_err)?,
                        AntispamCodeRecord {
                            first: row.try_get("first_code").map_err(map_err)?,
                            last: row.try_get("last_code").map_err(map_err)?,
                            meaning: row.try_get("meaning").map_err(map_err)?,
                        },
                    ))
                })
                .collect::<Result<Vec<(String, AntispamCodeRecord)>>>()?;
                let rows = sqlx::query(
                    "SELECT id, name, kind, preset, zone, dqs_key, enabled, ipv6, action, \
                     weight, created_at, health, health_answer, health_source, health_at \
                     FROM antispam_blocklist ORDER BY created_at, id",
                )
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?;
                let mut found = Vec::with_capacity(rows.len());
                for row in &rows {
                    let id: String = row.try_get("id").map_err(map_err)?;
                    let status: Option<String> = row.try_get("health").map_err(map_err)?;
                    let health = match status {
                        Some(status) => Some(AntispamHealthRecord {
                            status,
                            answer: row.try_get("health_answer").map_err(map_err)?,
                            source: row
                                .try_get::<Option<String>, _>("health_source")
                                .map_err(map_err)?
                                .unwrap_or_default(),
                            at: row
                                .try_get::<Option<i64>, _>("health_at")
                                .map_err(map_err)?
                                .unwrap_or(0),
                        }),
                        None => None,
                    };
                    found.push(AntispamBlocklistRecord {
                        name: row.try_get("name").map_err(map_err)?,
                        kind: row.try_get("kind").map_err(map_err)?,
                        preset: row.try_get("preset").map_err(map_err)?,
                        zone: row.try_get("zone").map_err(map_err)?,
                        dqs_key: row.try_get("dqs_key").map_err(map_err)?,
                        enabled: row.try_get::<i64, _>("enabled").map_err(map_err)? != 0,
                        ipv6: row.try_get::<i64, _>("ipv6").map_err(map_err)? != 0,
                        action: row.try_get("action").map_err(map_err)?,
                        weight: row.try_get("weight").map_err(map_err)?,
                        codes: codes
                            .iter()
                            .filter(|(owner, _)| *owner == id)
                            .map(|(_, code)| code.clone())
                            .collect(),
                        created_at: row.try_get("created_at").map_err(map_err)?,
                        health,
                        id,
                    });
                }
                Ok(found)
            }

            async fn write_codes(conn: &mut Conn, blocklist: &AntispamBlocklistRecord) -> Result<()> {
                sqlx::query("DELETE FROM antispam_blocklist_code WHERE blocklist_id = $1")
                    .bind(&blocklist.id)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                for (seq, code) in blocklist.codes.iter().enumerate() {
                    sqlx::query(
                        "INSERT INTO antispam_blocklist_code \
                         (blocklist_id, seq, first_code, last_code, meaning) \
                         VALUES ($1, $2, $3, $4, $5)",
                    )
                    .bind(&blocklist.id)
                    .bind(seq as i64)
                    .bind(&code.first)
                    .bind(&code.last)
                    .bind(&code.meaning)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                }
                Ok(())
            }

            async fn insert_blocklist(
                conn: &mut Conn,
                blocklist: &AntispamBlocklistRecord,
            ) -> Result<()> {
                let health = blocklist.health.as_ref();
                sqlx::query(
                    "INSERT INTO antispam_blocklist \
                     (id, name, kind, preset, zone, dqs_key, enabled, ipv6, action, weight, \
                      created_at, health, health_answer, health_source, health_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
                )
                .bind(&blocklist.id)
                .bind(&blocklist.name)
                .bind(&blocklist.kind)
                .bind(&blocklist.preset)
                .bind(&blocklist.zone)
                .bind(&blocklist.dqs_key)
                .bind(i64::from(blocklist.enabled))
                .bind(i64::from(blocklist.ipv6))
                .bind(&blocklist.action)
                .bind(blocklist.weight)
                .bind(blocklist.created_at)
                .bind(health.map(|h| h.status.clone()))
                .bind(health.and_then(|h| h.answer.clone()))
                .bind(health.map(|h| h.source.clone()))
                .bind(health.map(|h| h.at))
                .execute(&mut *conn)
                .await
                .map_err(map_err)
                .map_err(|error| duplicate(error, CONFLICT_ANTISPAM_ZONE))?;
                write_codes(conn, blocklist).await
            }

            pub async fn add_blocklist(
                conn: &mut Conn,
                blocklist: AntispamBlocklistRecord,
            ) -> Result<()> {
                insert_blocklist(conn, &blocklist).await?;
                bump(conn).await
            }

            /// Rewrites everything but the identity (`id`, `kind`,
            /// `preset`, `created_at`).
            pub async fn update_blocklist(
                conn: &mut Conn,
                blocklist: AntispamBlocklistRecord,
            ) -> Result<()> {
                let health = blocklist.health.as_ref();
                let updated = sqlx::query(
                    "UPDATE antispam_blocklist SET name = $1, zone = $2, dqs_key = $3, \
                     enabled = $4, ipv6 = $5, action = $6, weight = $7, health = $8, \
                     health_answer = $9, health_source = $10, health_at = $11 WHERE id = $12",
                )
                .bind(&blocklist.name)
                .bind(&blocklist.zone)
                .bind(&blocklist.dqs_key)
                .bind(i64::from(blocklist.enabled))
                .bind(i64::from(blocklist.ipv6))
                .bind(&blocklist.action)
                .bind(blocklist.weight)
                .bind(health.map(|h| h.status.clone()))
                .bind(health.and_then(|h| h.answer.clone()))
                .bind(health.map(|h| h.source.clone()))
                .bind(health.map(|h| h.at))
                .bind(&blocklist.id)
                .execute(&mut *conn)
                .await
                .map_err(map_err)
                .map_err(|error| duplicate(error, CONFLICT_ANTISPAM_ZONE))?
                .rows_affected();
                if updated == 0 {
                    return Err(StoreError::NotFound("antispam blocklist"));
                }
                write_codes(conn, &blocklist).await?;
                bump(conn).await
            }

            pub async fn delete_blocklist(conn: &mut Conn, id: String) -> Result<()> {
                let deleted = sqlx::query("DELETE FROM antispam_blocklist WHERE id = $1")
                    .bind(&id)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .rows_affected();
                if deleted == 0 {
                    return Err(StoreError::NotFound("antispam blocklist"));
                }
                sqlx::query("DELETE FROM antispam_blocklist_code WHERE blocklist_id = $1")
                    .bind(&id)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?;
                bump(conn).await
            }

            /// Records how a blocklist stands. Not a configuration change:
            /// the revision stays, so nodes do not reload for it.
            pub async fn set_blocklist_health(
                conn: &mut Conn,
                id: String,
                health: AntispamHealthRecord,
            ) -> Result<bool> {
                let updated = sqlx::query(
                    "UPDATE antispam_blocklist SET health = $1, health_answer = $2, \
                     health_source = $3, health_at = $4 WHERE id = $5",
                )
                .bind(&health.status)
                .bind(&health.answer)
                .bind(&health.source)
                .bind(health.at)
                .bind(&id)
                .execute(&mut *conn)
                .await
                .map_err(map_err)?
                .rows_affected();
                Ok(updated > 0)
            }

            pub async fn senders(conn: &mut Conn) -> Result<Vec<AntispamSenderRecord>> {
                sqlx::query(
                    "SELECT id, list, kind, value, action, note, created_at \
                     FROM antispam_sender ORDER BY created_at DESC, id DESC",
                )
                .fetch_all(&mut *conn)
                .await
                .map_err(map_err)?
                .iter()
                .map(|row: &$row| {
                    Ok(AntispamSenderRecord {
                        id: row.try_get("id").map_err(map_err)?,
                        list: row.try_get("list").map_err(map_err)?,
                        kind: row.try_get("kind").map_err(map_err)?,
                        value: row.try_get("value").map_err(map_err)?,
                        action: row.try_get("action").map_err(map_err)?,
                        note: row.try_get("note").map_err(map_err)?,
                        created_at: row.try_get("created_at").map_err(map_err)?,
                    })
                })
                .collect()
            }

            pub async fn add_sender(conn: &mut Conn, sender: AntispamSenderRecord) -> Result<()> {
                sqlx::query(
                    "INSERT INTO antispam_sender (id, list, kind, value, action, note, created_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7)",
                )
                .bind(&sender.id)
                .bind(&sender.list)
                .bind(&sender.kind)
                .bind(&sender.value)
                .bind(&sender.action)
                .bind(&sender.note)
                .bind(sender.created_at)
                .execute(&mut *conn)
                .await
                .map_err(map_err)
                .map_err(|error| duplicate(error, CONFLICT_ANTISPAM_SENDER))?;
                bump(conn).await
            }

            pub async fn delete_sender(conn: &mut Conn, id: String) -> Result<()> {
                let deleted = sqlx::query("DELETE FROM antispam_sender WHERE id = $1")
                    .bind(&id)
                    .execute(&mut *conn)
                    .await
                    .map_err(map_err)?
                    .rows_affected();
                if deleted == 0 {
                    return Err(StoreError::NotFound("antispam sender"));
                }
                bump(conn).await
            }
        }
    };
}

/// Conformance checks for the antispam tables, run by
/// [`crate::conformance::run`]. The settings row is one per database and
/// the database may be shared with other runs, so nothing here assumes it
/// starts unsaved or that the lists start empty.
pub(crate) mod conformance {
    use super::*;
    use crate::{Store, StoreError};
    use std::sync::Arc;

    fn unique(prefix: &str) -> String {
        format!("{prefix}{}", uuid::Uuid::now_v7().simple())
    }

    fn blocklist(zone: &str) -> AntispamBlocklistRecord {
        AntispamBlocklistRecord {
            id: unique("bl-"),
            name: "Example list".into(),
            kind: "ip".into(),
            preset: Some("spamhaus-zen".into()),
            zone: zone.into(),
            dqs_key: None,
            enabled: false,
            ipv6: true,
            action: "reject".into(),
            weight: 5.0,
            codes: vec![
                AntispamCodeRecord {
                    first: "127.0.0.4".into(),
                    last: "127.0.0.7".into(),
                    meaning: "XBL".into(),
                },
                AntispamCodeRecord {
                    first: "127.0.0.2".into(),
                    last: "127.0.0.2".into(),
                    meaning: "SBL".into(),
                },
            ],
            created_at: 100,
            health: None,
        }
    }

    pub async fn settings_are_seeded_once_and_updated(store: Arc<dyn Store>) {
        let before = store.antispam_settings().await.unwrap();
        assert_eq!(store.antispam_revision().await.unwrap(), before.revision);
        let zone = format!("{}.seed.test", unique("z"));
        let seed = AntispamSeed {
            settings: AntispamSettingsUpdate {
                enabled: false,
                junk_threshold: 4.5,
                reject_threshold: 9.0,
                weights: vec![("NO_DKIM".into(), 0.0), ("HELO_IP".into(), 3.5)],
                now: 50,
            },
            blocklists: vec![blocklist(&zone)],
        };
        let seeded = store.seed_antispam(seed.clone()).await.unwrap();
        // Whoever seeds first wins; a database nobody saved to takes it.
        assert_eq!(seeded, !before.saved);
        let after = store.antispam_settings().await.unwrap();
        assert!(after.saved);
        let lists = store.antispam_blocklists().await.unwrap();
        assert_eq!(lists.iter().any(|l| l.zone == zone), seeded);
        if seeded {
            assert_eq!(after.revision, before.revision + 1);
            assert!(!after.enabled);
            assert_eq!((after.junk_threshold, after.reject_threshold), (4.5, 9.0));
            assert_eq!(
                after.weights,
                [("HELO_IP".to_owned(), 3.5), ("NO_DKIM".to_owned(), 0.0)]
            );
            assert_eq!(after.updated_at, 50);
        } else {
            assert_eq!(after, before);
        }
        // A second seed never applies.
        assert!(!store.seed_antispam(seed).await.unwrap());

        let update = AntispamSettingsUpdate {
            enabled: true,
            junk_threshold: 6.25,
            reject_threshold: 15.0,
            weights: vec![("SPF_FAIL".into(), 4.0)],
            now: 60,
        };
        store.update_antispam_settings(update).await.unwrap();
        let updated = store.antispam_settings().await.unwrap();
        assert!(updated.saved && updated.enabled);
        assert!(updated.revision > after.revision);
        assert_eq!(
            (updated.junk_threshold, updated.reject_threshold),
            (6.25, 15.0)
        );
        // The weights are replaced, not merged.
        assert_eq!(updated.weights, [("SPF_FAIL".to_owned(), 4.0)]);
        assert_eq!(updated.updated_at, 60);
    }

    pub async fn blocklists_round_trip(store: Arc<dyn Store>) {
        let zone = format!("{}.bl.test", unique("z"));
        let mut list = blocklist(&zone);
        let id = list.id.clone();
        let find =
            |lists: Vec<AntispamBlocklistRecord>, id: &str| lists.into_iter().find(|l| l.id == id);
        let start = store.antispam_revision().await.unwrap();
        store.add_antispam_blocklist(list.clone()).await.unwrap();
        assert!(store.antispam_revision().await.unwrap() > start);
        let stored = find(store.antispam_blocklists().await.unwrap(), &id).unwrap();
        // Rules keep their order.
        assert_eq!(stored, list);

        // The zone is unique, whatever the id.
        let mut twin = blocklist(&zone);
        twin.name = "Twin".into();
        assert!(matches!(
            store.add_antispam_blocklist(twin.clone()).await,
            Err(StoreError::Conflict(CONFLICT_ANTISPAM_ZONE))
        ));
        twin.zone = format!("{}.bl.test", unique("z"));
        twin.created_at = 200;
        store.add_antispam_blocklist(twin.clone()).await.unwrap();
        // Oldest first.
        let lists = store.antispam_blocklists().await.unwrap();
        let position = |id: &str| lists.iter().position(|l| l.id == id).unwrap();
        assert!(position(&id) < position(&twin.id));

        // Health is not a configuration change.
        let revision = store.antispam_revision().await.unwrap();
        let health = AntispamHealthRecord {
            status: "refused".into(),
            answer: Some("127.255.255.254".into()),
            source: "traffic".into(),
            at: 300,
        };
        assert!(
            store
                .set_antispam_blocklist_health(&id, health.clone())
                .await
                .unwrap()
        );
        assert!(
            !store
                .set_antispam_blocklist_health("no-such-list", health.clone())
                .await
                .unwrap()
        );
        assert_eq!(store.antispam_revision().await.unwrap(), revision);
        let stored = find(store.antispam_blocklists().await.unwrap(), &id).unwrap();
        assert_eq!(stored.health, Some(health));

        // An update rewrites the settings and the rules, not the identity.
        list.name = "Renamed".into();
        list.dqs_key = Some("abcdefghij0123456789".into());
        list.enabled = true;
        list.ipv6 = false;
        list.action = "score".into();
        list.weight = 2.5;
        list.codes.truncate(1);
        list.kind = "domain".into();
        list.preset = None;
        list.created_at = 999;
        list.health = None;
        store.update_antispam_blocklist(list.clone()).await.unwrap();
        assert!(store.antispam_revision().await.unwrap() > revision);
        let stored = find(store.antispam_blocklists().await.unwrap(), &id).unwrap();
        assert_eq!(stored.name, "Renamed");
        assert_eq!(stored.dqs_key.as_deref(), Some("abcdefghij0123456789"));
        assert!(stored.enabled && !stored.ipv6);
        assert_eq!((stored.action.as_str(), stored.weight), ("score", 2.5));
        assert_eq!(stored.codes, list.codes);
        assert_eq!(stored.health, None);
        assert_eq!(stored.kind, "ip");
        assert_eq!(stored.preset.as_deref(), Some("spamhaus-zen"));
        assert_eq!(stored.created_at, 100);

        // Moving onto another list's zone is refused and changes nothing.
        list.zone = twin.zone.clone();
        assert!(matches!(
            store.update_antispam_blocklist(list.clone()).await,
            Err(StoreError::Conflict(CONFLICT_ANTISPAM_ZONE))
        ));
        let stored = find(store.antispam_blocklists().await.unwrap(), &id).unwrap();
        assert_eq!(stored.zone, zone);
        let mut ghost = blocklist(&format!("{}.bl.test", unique("z")));
        ghost.id = "no-such-list".into();
        assert!(matches!(
            store.update_antispam_blocklist(ghost).await,
            Err(StoreError::NotFound(_))
        ));

        store.delete_antispam_blocklist(&id).await.unwrap();
        assert!(matches!(
            store.delete_antispam_blocklist(&id).await,
            Err(StoreError::NotFound(_))
        ));
        assert!(find(store.antispam_blocklists().await.unwrap(), &id).is_none());
        // Its zone is free again, and its rules went with it.
        let mut again = blocklist(&zone);
        again.codes.clear();
        store.add_antispam_blocklist(again.clone()).await.unwrap();
        let stored = find(store.antispam_blocklists().await.unwrap(), &again.id).unwrap();
        assert!(stored.codes.is_empty());
        store.delete_antispam_blocklist(&again.id).await.unwrap();
        store.delete_antispam_blocklist(&twin.id).await.unwrap();
    }

    pub async fn senders_are_unique_by_kind_and_value(store: Arc<dyn Store>) {
        let domain = format!("{}.test", unique("d"));
        let sender = |list: &str, kind: &str, value: &str, created_at| AntispamSenderRecord {
            id: unique("s-"),
            list: list.into(),
            kind: kind.into(),
            value: value.into(),
            action: (list == "block").then(|| "junk".to_owned()),
            note: "why".into(),
            created_at,
        };
        let allowed = sender("allow", "domain", &domain, 10);
        let start = store.antispam_revision().await.unwrap();
        store.add_antispam_sender(allowed.clone()).await.unwrap();
        assert!(store.antispam_revision().await.unwrap() > start);
        // Not twice, and not in the other list either.
        for list in ["allow", "block"] {
            assert!(matches!(
                store
                    .add_antispam_sender(sender(list, "domain", &domain, 11))
                    .await,
                Err(StoreError::Conflict(CONFLICT_ANTISPAM_SENDER))
            ));
        }
        // The same text as another kind is another entry.
        let blocked = sender("block", "address", &domain, 20);
        store.add_antispam_sender(blocked.clone()).await.unwrap();

        let all = store.antispam_senders().await.unwrap();
        let mine: Vec<&AntispamSenderRecord> = all.iter().filter(|s| s.value == domain).collect();
        // Newest first.
        assert_eq!(mine, [&blocked, &allowed]);

        let revision = store.antispam_revision().await.unwrap();
        store.delete_antispam_sender(&allowed.id).await.unwrap();
        assert!(store.antispam_revision().await.unwrap() > revision);
        assert!(matches!(
            store.delete_antispam_sender(&allowed.id).await,
            Err(StoreError::NotFound(_))
        ));
        store
            .add_antispam_sender(sender("block", "domain", &domain, 30))
            .await
            .unwrap();
        for entry in store.antispam_senders().await.unwrap() {
            if entry.value == domain {
                store.delete_antispam_sender(&entry.id).await.unwrap();
            }
        }
    }
}
