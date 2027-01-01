//! Server-wide settings (docs/server-settings.md): one row, written by
//! compare-and-set on `revision`.

use crate::map_err;
use rp_store::{Result, ServerSettingsRecord};
use sqlx::Row;
use sqlx::postgres::PgRow;

type Conn = sqlx::PgConnection;

fn record(row: &PgRow) -> Result<ServerSettingsRecord> {
    Ok(ServerSettingsRecord {
        document: row.try_get("document").map_err(map_err)?,
        revision: row.try_get("revision").map_err(map_err)?,
        updated_at: row.try_get("updated_at").map_err(map_err)?,
    })
}

pub async fn load(conn: &mut Conn) -> Result<Option<ServerSettingsRecord>> {
    sqlx::query("SELECT document, revision, updated_at FROM server_settings WHERE id = 1")
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?
        .as_ref()
        .map(record)
        .transpose()
}

pub async fn save(
    conn: &mut Conn,
    document: String,
    updated_at: i64,
    expected: i64,
) -> Result<Option<ServerSettingsRecord>> {
    let sql = if expected == 0 {
        "INSERT INTO server_settings (id, document, revision, updated_at) \
         VALUES (1, $1, $3 + 1, $2) ON CONFLICT (id) DO NOTHING \
         RETURNING document, revision, updated_at"
    } else {
        "UPDATE server_settings SET document = $1, updated_at = $2, revision = revision + 1 \
         WHERE id = 1 AND revision = $3 RETURNING document, revision, updated_at"
    };
    sqlx::query(sql)
        .bind(document)
        .bind(updated_at)
        .bind(expected)
        .fetch_optional(&mut *conn)
        .await
        .map_err(map_err)?
        .as_ref()
        .map(record)
        .transpose()
}
