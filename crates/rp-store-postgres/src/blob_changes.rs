//! The reference counts of the `blob` table, changed without deadlocks.
//!
//! Emails with the same bytes share one `blob` row, so transactions of
//! different accounts meet on these rows: the account lock does not keep
//! them apart. The rules:
//!
//! 1. A transaction that can change more than one blob row collects the
//!    changes in a [`BlobChanges`] and applies them once.
//! 2. [`BlobChanges::apply`] takes the rows in one order for everyone, by
//!    organization and hash. A row that does not exist yet has its place in
//!    that order too: a second insert of it waits for the first.
//! 3. Blob rows are the last rows a transaction waits for. What it changes
//!    after them is under a lock it already holds: its account's. Only the
//!    `directory` row comes later (docs/contacts.md 2.8), and nobody waits
//!    for a blob while holding that one.
//! 4. The count a transaction leaves is the one its changes add up to, in
//!    whatever order they were collected.
//! 5. Whoever adds a reference for an account holds its row, at least `FOR
//!    KEY SHARE`: `delete_account` then sees the reference or comes first.
//!
//! A statement that changes a single blob row, and is the only one of its
//! transaction, follows them as it is (`finish_delivery`, `create_upload`
//! and the quarantine's).

use crate::map_err;
use rp_store::Result;
use std::collections::BTreeMap;

type Conn = sqlx::PgConnection;

#[derive(Debug, Default)]
struct Change {
    /// References taken, and references given back.
    taken: i64,
    released: i64,
    /// The size, for a row that may have to be made.
    size: Option<i64>,
}

/// Changes to blob rows, held back until the end of a transaction. Dropping
/// it without [`BlobChanges::apply`] loses them.
#[derive(Debug, Default)]
#[must_use]
pub(crate) struct BlobChanges {
    /// By organization and hash: the order of the locks (rule 2).
    rows: BTreeMap<(String, String), Change>,
}

impl BlobChanges {
    fn row(&mut self, org: String, hash: String) -> &mut Change {
        self.rows.entry((org, hash)).or_default()
    }

    /// One more reference to these bytes.
    pub(crate) fn take(&mut self, org: String, hash: String, size: i64) {
        let row = self.row(org, hash);
        row.taken += 1;
        row.size = Some(size);
    }

    /// `n` references fewer. Bytes nothing uses are only marked: a backup
    /// may still need them, so collection waits out a grace period.
    pub(crate) fn release(&mut self, org: String, hash: String, n: i64) {
        self.row(org, hash).released += n;
    }

    /// An upload of these bytes is gone. Uploads hold no reference, so the
    /// bytes are marked if nothing uses them. With a size, a missing row is
    /// made: an upload that was never used has none.
    pub(crate) fn upload_gone(&mut self, org: String, hash: String, size: Option<i64>) {
        let row = self.row(org, hash);
        row.size = row.size.or(size);
    }

    /// Writes the changes. The last step of the transaction (rule 3).
    pub(crate) async fn apply(self, conn: &mut Conn, now: i64) -> Result<()> {
        for ((org, hash), change) in self.rows {
            let query = if change.taken > 0 {
                sqlx::query(
                    "INSERT INTO blob (org_id, hash, size, refs, codec, gc_after) \
                     VALUES ($1, $2, $3, $4, 'raw', NULL) \
                     ON CONFLICT (org_id, hash) \
                     DO UPDATE SET refs = blob.refs + $4 - $5, gc_after = NULL",
                )
                .bind(org)
                .bind(hash)
                .bind(change.size)
                .bind(change.taken)
                .bind(change.released)
            } else if change.released > 0 {
                sqlx::query(
                    "UPDATE blob SET refs = refs - $3, gc_after = CASE \
                     WHEN refs - $3 <= 0 THEN $4 ELSE gc_after END \
                     WHERE org_id = $1 AND hash = $2",
                )
                .bind(org)
                .bind(hash)
                .bind(change.released)
                .bind(now)
            } else if let Some(size) = change.size {
                sqlx::query(
                    "INSERT INTO blob (org_id, hash, size, refs, codec, gc_after) \
                     VALUES ($1, $2, $3, 0, 'raw', $4) \
                     ON CONFLICT (org_id, hash) DO UPDATE SET gc_after = CASE \
                     WHEN blob.refs <= 0 THEN COALESCE(blob.gc_after, $4) \
                     ELSE blob.gc_after END",
                )
                .bind(org)
                .bind(hash)
                .bind(size)
                .bind(now)
            } else {
                sqlx::query(
                    "UPDATE blob SET gc_after = $3 WHERE org_id = $1 AND hash = $2 \
                     AND refs <= 0 AND gc_after IS NULL",
                )
                .bind(org)
                .bind(hash)
                .bind(now)
            };
            query.execute(&mut *conn).await.map_err(map_err)?;
        }
        Ok(())
    }
}
