//! Blocked attachment types per domain (docs/attachments.md 5): one row
//! per domain that saved a policy, written by compare-and-set on
//! `revision` in a single statement.

use crate::map_err;
use rp_core::AccountId;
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

/// The domains of the account's addresses, each with its stored policy:
/// one query, by the account's index and the policy's key. `<> ''` drops
/// an address without `@` (whose domain reads as NULL, which no row may
/// carry) as well as an empty domain, which validated addresses never
/// have.
pub async fn account_policies(
    conn: &mut Conn,
    account: AccountId,
) -> Result<Vec<(String, Option<AttachmentPolicyRecord>)>> {
    let sql = format!(
        "SELECT a.name AS account_domain, {} \
         FROM (SELECT DISTINCT lower(btrim(substring(address FROM '@([^@]*)$'))) AS name \
               FROM address WHERE account_id = $1) a \
         LEFT JOIN attachment_policy p ON p.domain = a.name \
         WHERE a.name <> ''",
        COLUMNS
            .split(", ")
            .map(|c| format!("p.{c}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(account.to_string())
        .fetch_all(&mut *conn)
        .await
        .map_err(map_err)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        let domain: String = row.try_get("account_domain").map_err(map_err)?;
        let stored: Option<String> = row.try_get("domain").map_err(map_err)?;
        let policy = stored.is_some().then(|| record(row)).transpose()?;
        out.push((domain, policy));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Whether the domain exists and, if it does, its stored policy: one
/// query, so that a domain deleted meanwhile is never read as one without
/// a policy.
pub async fn domain_policy(
    conn: &mut Conn,
    domain: String,
) -> Result<Option<Option<AttachmentPolicyRecord>>> {
    let sql = format!(
        "SELECT d.name AS known, {} FROM domain d \
         LEFT JOIN attachment_policy p ON p.domain = d.name WHERE d.name = $1",
        COLUMNS
            .split(", ")
            .map(|c| format!("p.{c}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(&domain)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?;
    let Some(row) = row else {
        return Ok(None);
    };
    let stored: Option<String> = row.try_get("domain").map_err(map_err)?;
    Ok(Some(stored.is_some().then(|| record(&row)).transpose()?))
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
/// revision cannot both succeed. A save for a domain that does not exist
/// is `NotFound`, the insert by its foreign key, the update by a look at
/// the domain when no row matched, in the same transaction.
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
    if row.is_none() && expected > 0 {
        // No row at that revision: the policy changed, or the domain (and
        // its row with it) is gone, which is not a change but `NotFound`.
        let known = sqlx::query("SELECT 1 FROM domain WHERE name = $1")
            .bind(&record_in.domain)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
        if known.is_none() {
            return Err(StoreError::NotFound("domain"));
        }
    }
    row.as_ref().map(record).transpose()
}
