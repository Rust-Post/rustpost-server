//! Immutable, content-addressed message storage.
//!
//! The durability contract: when `put` returns, the bytes survive a power
//! cut. The filesystem backend implements this itself because
//! `object_store`'s local backend does not fsync by default.

use async_trait::async_trait;
use rm_core::{BlobHash, OrgId};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BlobError {
    #[error("blob not found: {0}")]
    NotFound(BlobHash),
    #[error("blob integrity check failed: {0}")]
    Corrupt(BlobHash),
    #[error("invalid blob hash")]
    InvalidHash,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, BlobError>;

#[async_trait]
pub trait BlobStore: Send + Sync + 'static {
    /// Durably stores `data`, returning its hash. Storing the same content
    /// twice is a no-op.
    async fn put(&self, org: OrgId, data: Arc<Vec<u8>>) -> Result<BlobHash>;
    async fn get(&self, org: OrgId, hash: &BlobHash) -> Result<Vec<u8>>;
}

pub fn hash_of(data: &[u8]) -> BlobHash {
    let digest = Sha256::digest(data);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        hex.push(char::from_digit((byte & 0xf) as u32, 16).unwrap_or('0'));
    }
    BlobHash(hex)
}

/// Stores blobs under `<root>/<org>/<aa>/<bb>/<hash>`.
pub struct FsBlobStore {
    root: PathBuf,
}

impl FsBlobStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path_of(&self, org: OrgId, hash: &BlobHash) -> Result<PathBuf> {
        let h = &hash.0;
        // The hash ends up in a path, so reject anything that is not hex.
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BlobError::InvalidHash);
        }
        Ok(self
            .root
            .join(org.to_string())
            .join(&h[..2])
            .join(&h[2..4])
            .join(h))
    }
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

/// Temp file, fsync, rename, then fsync the directories the entry depends on.
fn write_durable(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("blob path has no parent"))?;
    if path.exists() {
        // An earlier writer may have crashed between rename and directory
        // sync, so a duplicate still has to reach disk before we report it.
        return sync_dir(dir);
    }
    std::fs::create_dir_all(dir)?;

    let tmp = dir.join(format!(".tmp-{}", uuid::Uuid::now_v7()));
    let result = (|| {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result?;

    // New directories must be synced too, or the entry can vanish on crash.
    let mut current = Some(dir);
    for _ in 0..4 {
        let Some(d) = current else { break };
        sync_dir(d)?;
        current = d.parent();
    }
    Ok(())
}

#[async_trait]
impl BlobStore for FsBlobStore {
    async fn put(&self, org: OrgId, data: Arc<Vec<u8>>) -> Result<BlobHash> {
        let hash = hash_of(&data);
        let path = self.path_of(org, &hash)?;
        tokio::task::spawn_blocking(move || write_durable(&path, &data))
            .await
            .map_err(std::io::Error::other)??;
        Ok(hash)
    }

    async fn get(&self, org: OrgId, hash: &BlobHash) -> Result<Vec<u8>> {
        let path = self.path_of(org, hash)?;
        let data = match tokio::fs::read(&path).await {
            Ok(data) => data,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(BlobError::NotFound(hash.clone()));
            }
            Err(e) => return Err(e.into()),
        };
        if hash_of(&data) != *hash {
            return Err(BlobError::Corrupt(hash.clone()));
        }
        Ok(data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, FsBlobStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = FsBlobStore::new(dir.path());
        (dir, store)
    }

    #[tokio::test]
    async fn round_trips_and_deduplicates() {
        let (_dir, store) = store();
        let org = OrgId::generate();
        let a = store.put(org, Arc::new(b"hello".to_vec())).await.unwrap();
        let b = store.put(org, Arc::new(b"hello".to_vec())).await.unwrap();
        assert_eq!(a, b);
        assert_eq!(store.get(org, &a).await.unwrap(), b"hello");
    }

    #[tokio::test]
    async fn organizations_are_isolated() {
        let (_dir, store) = store();
        let hash = store
            .put(OrgId::generate(), Arc::new(b"secret".to_vec()))
            .await
            .unwrap();
        assert!(matches!(
            store.get(OrgId::generate(), &hash).await,
            Err(BlobError::NotFound(_))
        ));
    }

    #[tokio::test]
    async fn rejects_path_traversal_in_hash() {
        let (_dir, store) = store();
        let hash = BlobHash("../../../../etc/passwd".into());
        assert!(matches!(
            store.get(OrgId::generate(), &hash).await,
            Err(BlobError::InvalidHash)
        ));
    }

    #[tokio::test]
    async fn detects_corruption() {
        let (dir, store) = store();
        let org = OrgId::generate();
        let hash = store.put(org, Arc::new(b"payload".to_vec())).await.unwrap();
        let h = &hash.0;
        let path = dir
            .path()
            .join(org.to_string())
            .join(&h[..2])
            .join(&h[2..4])
            .join(h);
        std::fs::write(path, b"tampered").unwrap();
        assert!(matches!(
            store.get(org, &hash).await,
            Err(BlobError::Corrupt(_))
        ));
    }
}
