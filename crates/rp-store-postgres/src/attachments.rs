//! Blocked attachment types per domain (docs/attachments.md 5): one row
//! per domain that saved a policy, written by compare-and-set on
//! `revision` in a single statement.

use crate::map_err;
use rp_store::{AttachmentPolicyRecord, Result, StoreError};
use sqlx::Row;
use sqlx::postgres::PgRow;

type Conn = sqlx::PgConnection;

const COLUMNS: &str = "domain, enabled, extensions, block_encrypted, revision, updated_at, save_id";

fn record(row: &PgRow) -> Result<AttachmentPolicyRecord> {
    let extensions: Option<String> = row.try_get("extensions").map_err(map_err)?;
    let extensions = extensions
        .map(|json| serde_json::from_str::<Vec<String>>(&json))
        .transpose()
        .map_err(|_| StoreError::Backend("malformed attachment policy in database".into()))?;
    Ok(AttachmentPolicyRecord {
        domain: row.try_get("domain").map_err(map_err)?,
        enabled: row.try_get("enabled").map_err(map_err)?,
        extensions,
        block_encrypted: row.try_get("block_encrypted").map_err(map_err)?,
        revision: row.try_get("revision").map_err(map_err)?,
        updated_at: row.try_get("updated_at").map_err(map_err)?,
        save_id: row.try_get("save_id").map_err(map_err)?,
    })
}

pub async fn policies(
    conn: &mut Conn,
    domains: Vec<String>,
) -> Result<Vec<AttachmentPolicyRecord>> {
    let sql =
        format!("SELECT {COLUMNS} FROM attachment_policy WHERE domain = ANY($1) ORDER BY domain");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&domains)
        .fetch_all(&mut *conn)
        .await
        .map_err(map_err)?;
    rows.iter().map(record).collect()
}

/// The first save (`expected` 0) inserts a row where none is; a later one
/// updates the row whose revision is `expected`. Either takes its revision
/// from the sequence and is one statement, so two saves against the same
/// revision cannot both succeed.
pub async fn save(
    conn: &mut Conn,
    record_in: AttachmentPolicyRecord,
    expected: i64,
) -> Result<Option<AttachmentPolicyRecord>> {
    if expected < 0 {
        return Ok(None);
    }
    let extensions = record_in
        .extensions
        .as_ref()
        .map(|list| serde_json::to_string(list).unwrap_or_else(|_| "[]".into()));
    let sql = if expected == 0 {
        format!(
            "INSERT INTO attachment_policy ({COLUMNS}) \
             VALUES ($1, $2, $3, $4, nextval('attachment_policy_revision'), $5, $6) \
             ON CONFLICT (domain) DO NOTHING RETURNING {COLUMNS}"
        )
    } else {
        format!(
            "UPDATE attachment_policy SET enabled = $2, extensions = $3, block_encrypted = $4, \
             revision = nextval('attachment_policy_revision'), updated_at = $5, save_id = $6 \
             WHERE domain = $1 AND revision = $7 RETURNING {COLUMNS}"
        )
    };
    let mut query = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&record_in.domain)
        .bind(record_in.enabled)
        .bind(extensions)
        .bind(record_in.block_encrypted)
        .bind(record_in.updated_at)
        .bind(&record_in.save_id);
    if expected > 0 {
        query = query.bind(expected);
    }
    let row = match query.fetch_optional(&mut *conn).await {
        Ok(row) => row,
        Err(sqlx::Error::Database(db)) if db.is_foreign_key_violation() => {
            return Err(StoreError::NotFound("domain"));
        }
        Err(error) => return Err(map_err(error)),
    };
    row.as_ref().map(record).transpose()
}
