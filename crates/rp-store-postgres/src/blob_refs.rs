//! Every blob address the database refers to, for `rustpost blobs migrate`
//! (docs/storage.md section 5). Not part of the `Store` trait: only the
//! operator's copy between blob backends needs it.

use crate::{PostgresStore, map_err};
use rp_core::{BlobHash, OrgId};
use rp_store::{Result, StoreError};

impl PostgresStore {
    /// Up to `limit` distinct `(org, hash)` pairs after `after`, in order.
    /// Rows of `blob` (emails, queued messages, contact values, expired
    /// uploads) and of `upload` (uploads still in use, which `blob` only
    /// learns about when they expire). Each branch walks its primary key or
    /// index from `after`, so a page costs the same at the end as at the
    /// start.
    pub async fn blob_references(
        &self,
        after: Option<&(OrgId, BlobHash)>,
        limit: i64,
    ) -> Result<Vec<(OrgId, BlobHash)>> {
        let (org, hash) = after
            .map(|(org, hash)| (org.to_string(), hash.0.clone()))
            .unwrap_or_default();
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT org_id, hash FROM ( \
               (SELECT org_id, hash FROM blob \
                WHERE (org_id, hash) > ($1, $2) ORDER BY org_id, hash LIMIT $3) \
               UNION \
               (SELECT org_id, blob_hash AS hash FROM upload \
                WHERE (org_id, blob_hash) > ($1, $2) ORDER BY org_id, blob_hash LIMIT $3) \
             ) refs ORDER BY org_id, hash LIMIT $3",
        )
        .bind(org)
        .bind(hash)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(map_err)?;
        rows.into_iter()
            .map(|(org, hash)| {
                let org = org
                    .parse()
                    .map_err(|_| StoreError::Backend(format!("bad org id {org:?} in blob")))?;
                Ok((org, BlobHash(hash)))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing;

    #[tokio::test]
    async fn every_referenced_blob_is_listed_once_in_pages() {
        use rp_store::Store;

        let store = testing::store().await;
        let orgs = [
            store.create_org("a").await.unwrap(),
            store.create_org("b").await.unwrap(),
        ];
        let account = store
            .create_account(orgs[0], "a@a.example", "A")
            .await
            .unwrap()
            .id
            .to_string();
        let mut expected = Vec::new();
        for org in orgs {
            for n in 0..5 {
                let hash = format!("{n:064x}");
                sqlx::query(
                    "INSERT INTO blob (org_id, hash, size, refs, codec) VALUES ($1, $2, 1, 1, 'raw')",
                )
                .bind(org.to_string())
                .bind(&hash)
                .execute(&store.pool)
                .await
                .unwrap();
                expected.push((org, BlobHash(hash)));
            }
        }
        // An upload still in use: in `upload` only, and one also in `blob`.
        for n in [3u32, 99] {
            sqlx::query(
                "INSERT INTO upload (account_id, blob_hash, org_id, media_type, size, \
                 created_at, expires_at) VALUES ($1, $2, $3, 'text/plain', 1, 0, 1)",
            )
            .bind(&account)
            .bind(format!("{n:064x}"))
            .bind(orgs[0].to_string())
            .execute(&store.pool)
            .await
            .unwrap();
        }
        expected.push((orgs[0], BlobHash(format!("{:064x}", 99))));
        expected.sort_by(|a, b| (a.0.to_string(), &a.1.0).cmp(&(b.0.to_string(), &b.1.0)));

        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let page = store.blob_references(after.as_ref(), 3).await.unwrap();
            if page.is_empty() {
                break;
            }
            assert!(page.len() <= 3);
            after = page.last().cloned();
            seen.extend(page);
        }
        assert_eq!(seen, expected);
    }
}
