//! The SQL behind the antispam settings, blocklists and sender lists.

use crate::map_err;
use rp_store::{
    AntispamBlocklistRecord, AntispamCodeRecord, AntispamHealthRecord, AntispamSeed,
    AntispamSenderRecord, AntispamSettingsRecord, AntispamSettingsUpdate, CONFLICT_ANTISPAM_SENDER,
    CONFLICT_ANTISPAM_ZONE, Result, StoreError,
};
use sqlx::Row;

type Conn = sqlx::PgConnection;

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
        .map(|row: &sqlx::postgres::PgRow| {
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

pub async fn update_settings(conn: &mut Conn, update: AntispamSettingsUpdate) -> Result<()> {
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
    .map(|row: &sqlx::postgres::PgRow| {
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

async fn insert_blocklist(conn: &mut Conn, blocklist: &AntispamBlocklistRecord) -> Result<()> {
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

pub async fn add_blocklist(conn: &mut Conn, blocklist: AntispamBlocklistRecord) -> Result<()> {
    insert_blocklist(conn, &blocklist).await?;
    bump(conn).await
}

/// Rewrites everything but the identity (`id`, `kind`,
/// `preset`, `created_at`).
pub async fn update_blocklist(conn: &mut Conn, blocklist: AntispamBlocklistRecord) -> Result<()> {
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
    .map(|row: &sqlx::postgres::PgRow| {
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
