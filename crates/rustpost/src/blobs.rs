//! `rustpost blobs migrate`: copies every blob the database refers to from
//! one backend to another (docs/storage.md section 5).
//!
//! Idempotent and resumable: a blob already in the target is skipped, so
//! running it again after an interruption, or after new mail arrived,
//! copies only what is missing. Every copy is read back from the target
//! and its hash checked. The source is only ever read.

use rp_blob::{BlobError, BlobStore};
use rp_core::{BlobHash, OrgId};
use rp_store_postgres::PostgresStore;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Addresses read from the database at a time.
const PAGE: i64 = 1000;

#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Blobs copied at the same time.
    pub concurrency: usize,
    /// Also read back blobs that were already in the target, and copy
    /// again those that turn out corrupt there.
    pub verify_existing: bool,
}

/// What a run did.
#[derive(Debug, Default)]
pub struct Totals {
    /// Addresses looked at.
    pub checked: u64,
    pub copied: u64,
    /// Already in the target (and, with `verify_existing`, intact).
    pub present: u64,
    /// In the database but in neither backend: nothing to copy.
    pub missing: Vec<(OrgId, BlobHash)>,
    /// Could not be copied, with why.
    pub failed: Vec<(OrgId, BlobHash, String)>,
}

enum Outcome {
    Copied,
    Present,
    Missing,
    Failed(String),
}

pub async fn migrate(
    postgres: &PostgresStore,
    source: Arc<dyn BlobStore>,
    target: Arc<dyn BlobStore>,
    options: Options,
    progress: &mut dyn FnMut(&Totals),
) -> anyhow::Result<Totals> {
    let mut totals = Totals::default();
    let slots = Arc::new(Semaphore::new(options.concurrency.max(1)));
    let mut after = None;
    loop {
        let page = postgres.blob_references(after.as_ref(), PAGE).await?;
        let Some(last) = page.last().cloned() else {
            break;
        };
        let mut tasks = JoinSet::new();
        for (org, hash) in page {
            let (source, target, slots) = (source.clone(), target.clone(), slots.clone());
            tasks.spawn(async move {
                let _slot = slots.acquire_owned().await;
                let outcome = copy_one(&*source, &*target, org, &hash, options).await;
                (org, hash, outcome)
            });
        }
        while let Some(joined) = tasks.join_next().await {
            let (org, hash, outcome) = joined?;
            totals.checked += 1;
            match outcome {
                Outcome::Copied => totals.copied += 1,
                Outcome::Present => totals.present += 1,
                Outcome::Missing => totals.missing.push((org, hash)),
                Outcome::Failed(why) => totals.failed.push((org, hash, why)),
            }
        }
        progress(&totals);
        after = Some(last);
    }
    Ok(totals)
}

async fn copy_one(
    source: &dyn BlobStore,
    target: &dyn BlobStore,
    org: OrgId,
    hash: &BlobHash,
    options: Options,
) -> Outcome {
    match target.exists(org, hash).await {
        Ok(true) if !options.verify_existing => return Outcome::Present,
        Ok(true) => match target.get(org, hash).await {
            Ok(_) => return Outcome::Present,
            // A bad copy in the target (never the source) is replaced.
            Err(BlobError::Corrupt(_)) => {
                if let Err(error) = target.delete(org, hash).await {
                    return Outcome::Failed(format!(
                        "corrupt in the target and could not be deleted there: {error}"
                    ));
                }
            }
            Err(BlobError::NotFound(_)) => {}
            Err(error) => return Outcome::Failed(format!("reading the target: {error}")),
        },
        Ok(false) => {}
        Err(error) => return Outcome::Failed(format!("looking in the target: {error}")),
    }
    let data = match source.get(org, hash).await {
        Ok(data) => data,
        Err(BlobError::NotFound(_)) => return Outcome::Missing,
        Err(BlobError::Corrupt(_)) => {
            return Outcome::Failed(
                "corrupt in the source: its bytes do not match the hash".into(),
            );
        }
        Err(error) => return Outcome::Failed(format!("reading the source: {error}")),
    };
    match target.put(org, Arc::new(data)).await {
        Ok(stored) if stored == *hash => {}
        Ok(stored) => return Outcome::Failed(format!("the target stored it as {stored}")),
        Err(error) => return Outcome::Failed(format!("writing the target: {error}")),
    }
    // Read back: the copy counts only once the target returns the bytes
    // that hash to the address (`get` checks).
    match target.get(org, hash).await {
        Ok(_) => Outcome::Copied,
        Err(error) => Outcome::Failed(format!("reading the copy back: {error}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_blob::FsBlobStore;
    use rp_mail::Mail;
    use rp_store::Store;

    const OPTIONS: Options = Options {
        concurrency: 4,
        verify_existing: false,
    };

    fn quiet(_: &Totals) {}

    #[tokio::test(flavor = "multi_thread")]
    async fn copies_everything_once_and_resumes() {
        let dir = tempfile::tempdir().unwrap();
        let postgres = Arc::new(rp_store_postgres::testing::store().await);
        let source: Arc<dyn BlobStore> = Arc::new(FsBlobStore::new(dir.path().join("a")));
        let target: Arc<dyn BlobStore> = Arc::new(FsBlobStore::new(dir.path().join("b")));
        let mail = Mail::new(postgres.clone() as Arc<dyn Store>, source.clone());
        let org = mail.create_org("example.org").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let password = uuid::Uuid::now_v7().to_string();
        let ana = mail
            .create_user(org, "ana@example.org", "Ana", password)
            .await
            .unwrap();
        let mut hashes = Vec::new();
        for n in 0..12 {
            let raw = format!(
                "From: a@example.net\r\nTo: ana@example.org\r\nSubject: {n}\r\n\r\nbody {n}\r\n"
            );
            let raw = Arc::new(raw.into_bytes());
            hashes.push(rp_blob::hash_of(&raw));
            mail.deliver(&ana, raw).await.unwrap();
        }

        let first = migrate(
            &postgres,
            source.clone(),
            target.clone(),
            OPTIONS,
            &mut quiet,
        )
        .await
        .unwrap();
        assert_eq!((first.copied, first.present), (12, 0), "{first:?}");
        assert!(first.missing.is_empty() && first.failed.is_empty());
        for hash in &hashes {
            assert!(target.exists(org, hash).await.unwrap());
            // The source still has everything.
            assert!(source.exists(org, hash).await.unwrap());
        }

        // Interrupted or not, a second run copies only what is new.
        let raw = Arc::new(b"From: a@example.net\r\nSubject: late\r\n\r\nlate\r\n".to_vec());
        mail.deliver(&ana, raw).await.unwrap();
        let second = migrate(
            &postgres,
            source.clone(),
            target.clone(),
            OPTIONS,
            &mut quiet,
        )
        .await
        .unwrap();
        assert_eq!((second.copied, second.present), (1, 12), "{second:?}");

        // A blob lost from the source is reported, not invented; one corrupt
        // in the target is found and copied again with verify_existing.
        let lost = rp_blob::hash_of(b"lost");
        deliver_without_bytes(&postgres, org, &lost).await;
        let h = &hashes[0].0;
        let copy = dir
            .path()
            .join("b")
            .join(org.to_string())
            .join(&h[..2])
            .join(&h[2..4])
            .join(h);
        std::fs::write(&copy, b"tampered").unwrap();
        let verify = Options {
            verify_existing: true,
            ..OPTIONS
        };
        let mut pages = 0;
        let third = migrate(
            &postgres,
            source.clone(),
            target.clone(),
            verify,
            &mut |_| pages += 1,
        )
        .await
        .unwrap();
        assert!(pages >= 1);
        assert_eq!(third.missing, [(org, lost)]);
        assert_eq!((third.copied, third.present), (1, 12), "{third:?}");
        assert!(third.failed.is_empty(), "{third:?}");
        assert!(target.get(org, &hashes[0]).await.is_ok());
    }

    /// A `blob` row without bytes anywhere, as after a lost disk.
    async fn deliver_without_bytes(postgres: &PostgresStore, org: OrgId, hash: &BlobHash) {
        // Through a deliver into a store whose blob writes go nowhere.
        struct Nowhere;
        #[async_trait::async_trait]
        impl BlobStore for Nowhere {
            async fn put(&self, _: OrgId, data: Arc<Vec<u8>>) -> rp_blob::Result<BlobHash> {
                Ok(rp_blob::hash_of(&data))
            }
            async fn get(&self, _: OrgId, hash: &BlobHash) -> rp_blob::Result<Vec<u8>> {
                Err(BlobError::NotFound(hash.clone()))
            }
        }
        let store = postgres.reopen().await.unwrap();
        let mail = Mail::new(Arc::new(store), Arc::new(Nowhere));
        let ana = mail
            .lookup_recipient("ana@example.org")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ana.org_id, org);
        mail.deliver(&ana, Arc::new(b"lost".to_vec()))
            .await
            .unwrap();
        assert!(
            postgres
                .blob_references(None, 1000)
                .await
                .unwrap()
                .contains(&(org, hash.clone()))
        );
    }
}
