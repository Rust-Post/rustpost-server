//! The look of the web apps (docs/branding.md): one row and its images,
//! written together by compare-and-set on `revision`.

use crate::map_err;
use rp_store::{BrandingImage, BrandingImageInfo, BrandingRecord, BrandingSave, Result};
use sqlx::Row;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgRow};
use std::time::Duration;

type Conn = sqlx::PgConnection;

/// The connections for the reads that every page load makes, without a
/// session. They are apart from the mail's, so that no number of visitors,
/// and no lock on these tables, can take a connection from the mail.
/// PostgreSQL ends a read that waits: a page that gave up frees nothing by
/// itself. The limit is a setting of the connection and not of a
/// transaction, because sqlx returns a connection with its transaction open
/// when a request is dropped while the transaction begins.
///
/// They are opened when the first page asks, and closed when idle.
pub fn pool(options: PgConnectOptions) -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(Duration::from_secs(2))
        .connect_lazy_with(options.options([("statement_timeout", "1500ms")]))
}

fn image_info(row: &PgRow) -> Result<BrandingImageInfo> {
    Ok(BrandingImageInfo {
        slot: row.try_get("slot").map_err(map_err)?,
        hash: row.try_get("hash").map_err(map_err)?,
        width: row.try_get("width").map_err(map_err)?,
        height: row.try_get("height").map_err(map_err)?,
    })
}

/// The settings and their images in one statement, so that they are always
/// of the same save.
pub async fn load(conn: &mut Conn) -> Result<BrandingRecord> {
    let rows = sqlx::query(
        "SELECT b.name, b.primary_color, b.accent_color, b.revision, b.updated_at, \
                i.slot, i.hash, i.width, i.height \
         FROM branding b LEFT JOIN branding_image i ON TRUE ORDER BY i.slot",
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(map_err)?;
    let Some(first) = rows.first() else {
        return Ok(BrandingRecord::default());
    };
    let mut record = BrandingRecord {
        name: first.try_get("name").map_err(map_err)?,
        primary_color: first.try_get("primary_color").map_err(map_err)?,
        accent_color: first.try_get("accent_color").map_err(map_err)?,
        revision: first.try_get("revision").map_err(map_err)?,
        updated_at: first.try_get("updated_at").map_err(map_err)?,
        images: Vec::new(),
    };
    for row in &rows {
        let slot: Option<String> = row.try_get("slot").map_err(map_err)?;
        if slot.is_some() {
            record.images.push(image_info(row)?);
        }
    }
    Ok(record)
}

pub async fn image(conn: &mut Conn, slot: String) -> Result<Option<BrandingImage>> {
    let row =
        sqlx::query("SELECT slot, hash, width, height, png FROM branding_image WHERE slot = $1")
            .bind(slot)
            .fetch_optional(&mut *conn)
            .await
            .map_err(map_err)?;
    row.map(|row| {
        Ok(BrandingImage {
            info: image_info(&row)?,
            png: row.try_get("png").map_err(map_err)?,
        })
    })
    .transpose()
}

/// Runs in one transaction. The first statement takes the row's lock (or
/// waits for the first insert), so of two saves against one revision the
/// second finds another revision and touches no image.
pub async fn save(
    conn: &mut Conn,
    save: BrandingSave,
    expected: i64,
) -> Result<Option<BrandingRecord>> {
    let sql = if expected == 0 {
        "INSERT INTO branding (id, name, primary_color, accent_color, revision, updated_at) \
         VALUES (1, $1, $2, $3, $5 + 1, $4) ON CONFLICT (id) DO NOTHING"
    } else {
        "UPDATE branding SET name = $1, primary_color = $2, accent_color = $3, \
         updated_at = $4, revision = revision + 1 WHERE id = 1 AND revision = $5"
    };
    let done = sqlx::query(sql)
        .bind(&save.name)
        .bind(&save.primary_color)
        .bind(&save.accent_color)
        .bind(save.updated_at)
        .bind(expected)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    if done.rows_affected() == 0 {
        return Ok(None);
    }
    sqlx::query("DELETE FROM branding_image WHERE slot = ANY($1)")
        .bind(&save.remove_images)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    for image in &save.put_images {
        sqlx::query(
            "INSERT INTO branding_image (slot, hash, width, height, png) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (slot) DO UPDATE SET \
             hash = EXCLUDED.hash, width = EXCLUDED.width, height = EXCLUDED.height, \
             png = EXCLUDED.png",
        )
        .bind(&image.info.slot)
        .bind(&image.info.hash)
        .bind(image.info.width)
        .bind(image.info.height)
        .bind(&image.png)
        .execute(&mut *conn)
        .await
        .map_err(map_err)?;
    }
    load(conn).await.map(Some)
}
