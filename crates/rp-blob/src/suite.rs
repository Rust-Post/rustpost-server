//! The behaviour every backend shares, run against each of them. A new
//! backend gets a [`Harness`] and one test that calls [`run`].

use crate::{BlobError, BlobStore, hash_of};
use async_trait::async_trait;
use rp_core::{BlobHash, OrgId};
use std::sync::Arc;

/// A backend under test, with the two things only it knows how to do.
#[async_trait]
pub trait Harness: Sync {
    fn store(&self) -> &dyn BlobStore;
    /// Replaces the stored bytes of a blob behind the store's back.
    async fn tamper(&self, org: OrgId, hash: &BlobHash, data: &[u8]);
    /// Temporary objects or files left over from writers of `org`.
    async fn leftovers(&self, org: OrgId) -> usize;
}

pub async fn run(harness: &dyn Harness) {
    round_trips_and_deduplicates(harness).await;
    organizations_are_isolated(harness).await;
    streamed_blobs_match_put(harness).await;
    large_streamed_blobs(harness).await;
    rejects_path_traversal_in_hash(harness).await;
    detects_corruption(harness).await;
    exists_and_delete(harness).await;
}

async fn round_trips_and_deduplicates(harness: &dyn Harness) {
    let store = harness.store();
    let org = OrgId::generate();
    let a = store.put(org, Arc::new(b"hello".to_vec())).await.unwrap();
    let b = store.put(org, Arc::new(b"hello".to_vec())).await.unwrap();
    assert_eq!(a, b);
    assert_eq!(a, hash_of(b"hello"));
    assert_eq!(store.get(org, &a).await.unwrap(), b"hello");
    // Empty content is a blob like any other.
    let empty = store.put(org, Arc::new(Vec::new())).await.unwrap();
    assert!(store.get(org, &empty).await.unwrap().is_empty());
}

async fn organizations_are_isolated(harness: &dyn Harness) {
    let store = harness.store();
    let hash = store
        .put(OrgId::generate(), Arc::new(b"secret".to_vec()))
        .await
        .unwrap();
    assert!(matches!(
        store.get(OrgId::generate(), &hash).await,
        Err(BlobError::NotFound(_))
    ));
    assert!(!store.exists(OrgId::generate(), &hash).await.unwrap());
}

async fn streamed_blobs_match_put(harness: &dyn Harness) {
    let store = harness.store();
    let org = OrgId::generate();
    let mut writer = store.writer(org).await.unwrap();
    for chunk in [&b"hel"[..], b"", b"lo"] {
        writer.write(chunk).await.unwrap();
    }
    let (hash, size) = writer.finish().await.unwrap();
    assert_eq!((hash.clone(), size), (hash_of(b"hello"), 5));
    assert_eq!(store.get(org, &hash).await.unwrap(), b"hello");

    // The same content again, then an abandoned writer: neither leaves a
    // temporary object behind.
    let mut again = store.writer(org).await.unwrap();
    again.write(b"hello").await.unwrap();
    assert_eq!(again.finish().await.unwrap().0, hash);
    let mut abandoned = store.writer(org).await.unwrap();
    abandoned.write(b"partial").await.unwrap();
    drop(abandoned);
    assert_eq!(harness.leftovers(org).await, 0);
}

/// Bigger than the S3 backend's part size, in uneven pieces, so a backend
/// that switches to multipart upload does, and the parts line up.
async fn large_streamed_blobs(harness: &dyn Harness) {
    let store = harness.store();
    let org = OrgId::generate();
    let data: Vec<u8> = (0..(crate::s3::PART_SIZE * 2 + 12_345))
        .map(|i| (i % 251) as u8)
        .collect();
    let mut writer = store.writer(org).await.unwrap();
    for chunk in data.chunks(1_000_003) {
        writer.write(chunk).await.unwrap();
    }
    let (hash, size) = writer.finish().await.unwrap();
    assert_eq!((hash.clone(), size), (hash_of(&data), data.len() as u64));
    assert_eq!(store.get(org, &hash).await.unwrap(), data);

    // Once more, to the same address; then abandoned halfway.
    let mut again = store.writer(org).await.unwrap();
    for chunk in data.chunks(3_000_017) {
        again.write(chunk).await.unwrap();
    }
    assert_eq!(again.finish().await.unwrap().0, hash);
    let mut abandoned = store.writer(org).await.unwrap();
    abandoned
        .write(&data[..crate::s3::PART_SIZE + 1])
        .await
        .unwrap();
    drop(abandoned);
    // An abandoned multipart upload is aborted in the background.
    for _ in 0..50 {
        if harness.leftovers(org).await == 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(harness.leftovers(org).await, 0);
}

async fn rejects_path_traversal_in_hash(harness: &dyn Harness) {
    let store = harness.store();
    for bad in [
        "../../../../etc/passwd",
        "",
        &"g".repeat(64),
        &"a".repeat(63),
    ] {
        let hash = BlobHash(bad.into());
        assert!(
            matches!(
                store.get(OrgId::generate(), &hash).await,
                Err(BlobError::InvalidHash)
            ),
            "{bad}"
        );
        assert!(matches!(
            store.exists(OrgId::generate(), &hash).await,
            Err(BlobError::InvalidHash)
        ));
    }
}

async fn detects_corruption(harness: &dyn Harness) {
    let store = harness.store();
    let org = OrgId::generate();
    let hash = store.put(org, Arc::new(b"payload".to_vec())).await.unwrap();
    harness.tamper(org, &hash, b"tampered").await;
    assert!(matches!(
        store.get(org, &hash).await,
        Err(BlobError::Corrupt(_))
    ));
}

async fn exists_and_delete(harness: &dyn Harness) {
    let store = harness.store();
    let org = OrgId::generate();
    let hash = store.put(org, Arc::new(b"to go".to_vec())).await.unwrap();
    assert!(store.exists(org, &hash).await.unwrap());
    store.delete(org, &hash).await.unwrap();
    assert!(!store.exists(org, &hash).await.unwrap());
    assert!(matches!(
        store.get(org, &hash).await,
        Err(BlobError::NotFound(_))
    ));
    // Deleting what is not there is not an error, and putting it again
    // brings it back.
    store.delete(org, &hash).await.unwrap();
    store.put(org, Arc::new(b"to go".to_vec())).await.unwrap();
    assert_eq!(store.get(org, &hash).await.unwrap(), b"to go");
}
