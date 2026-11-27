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

    /// Starts a blob whose content arrives in pieces, such as an upload, so
    /// it need not sit in memory whole. Dropping the writer before
    /// [`BlobWriter::finish`] discards what was written. The default keeps
    /// the pieces in memory and calls [`BlobStore::put`].
    async fn writer(&self, org: OrgId) -> Result<Box<dyn BlobWriter + '_>> {
        Ok(Box::new(MemoryWriter {
            store: self,
            org,
            data: Vec::new(),
        }))
    }
}

/// A blob being written; see [`BlobStore::writer`].
#[async_trait]
pub trait BlobWriter: Send {
    async fn write(&mut self, chunk: &[u8]) -> Result<()>;
    /// Makes the blob durable, with the same guarantee as
    /// [`BlobStore::put`], and returns its hash and size.
    async fn finish(self: Box<Self>) -> Result<(BlobHash, u64)>;
}

struct MemoryWriter<'a, S: ?Sized> {
    store: &'a S,
    org: OrgId,
    data: Vec<u8>,
}

#[async_trait]
impl<S: BlobStore + ?Sized> BlobWriter for MemoryWriter<'_, S> {
    async fn write(&mut self, chunk: &[u8]) -> Result<()> {
        self.data.extend_from_slice(chunk);
        Ok(())
    }

    async fn finish(self: Box<Self>) -> Result<(BlobHash, u64)> {
        let size = self.data.len() as u64;
        let hash = self.store.put(self.org, Arc::new(self.data)).await?;
        Ok((hash, size))
    }
}

pub fn hash_of(data: &[u8]) -> BlobHash {
    hex(&Sha256::digest(data))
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

fn hex(digest: &[u8]) -> BlobHash {
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        hex.push(char::from_digit((byte & 0xf) as u32, 16).unwrap_or('0'));
    }
    BlobHash(hex)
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

    sync_parents(dir)
}

/// New directories must be synced too, or the entry can vanish on crash.
fn sync_parents(dir: &Path) -> std::io::Result<()> {
    let mut current = Some(dir);
    for _ in 0..4 {
        let Some(d) = current else { break };
        sync_dir(d)?;
        current = d.parent();
    }
    Ok(())
}

/// Moves a finished temporary file to its content address, durably.
fn settle(tmp: &Path, path: &Path) -> std::io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("blob path has no parent"))?;
    if path.exists() {
        std::fs::remove_file(tmp)?;
        return sync_dir(dir);
    }
    std::fs::create_dir_all(dir)?;
    std::fs::rename(tmp, path)?;
    sync_parents(dir)
}

/// Streams into a temporary file beside the org's blobs, hashing as it
/// goes; `finish` renames it to its content address.
struct FsWriter {
    root: PathBuf,
    org: OrgId,
    tmp: PathBuf,
    file: Option<tokio::fs::File>,
    hasher: Sha256,
    size: u64,
}

impl Drop for FsWriter {
    fn drop(&mut self) {
        if self.file.is_some() {
            let _ = std::fs::remove_file(&self.tmp);
        }
    }
}

#[async_trait]
impl BlobWriter for FsWriter {
    async fn write(&mut self, chunk: &[u8]) -> Result<()> {
        use tokio::io::AsyncWriteExt;

        let file = self
            .file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("blob writer already finished"))?;
        file.write_all(chunk).await?;
        self.hasher.update(chunk);
        self.size += chunk.len() as u64;
        Ok(())
    }

    async fn finish(mut self: Box<Self>) -> Result<(BlobHash, u64)> {
        let Some(mut file) = self.file.take() else {
            return Err(std::io::Error::other("blob writer already finished").into());
        };
        let result = async {
            use tokio::io::AsyncWriteExt;
            file.flush().await?;
            file.sync_all().await?;
            drop(file);
            let hash = hex(&std::mem::take(&mut self.hasher).finalize());
            let path = FsBlobStore::new(self.root.clone()).path_of(self.org, &hash)?;
            let tmp = self.tmp.clone();
            tokio::task::spawn_blocking(move || settle(&tmp, &path))
                .await
                .map_err(std::io::Error::other)??;
            Ok((hash, self.size))
        }
        .await;
        if result.is_err() {
            let _ = std::fs::remove_file(&self.tmp);
        }
        result
    }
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

    async fn writer(&self, org: OrgId) -> Result<Box<dyn BlobWriter + '_>> {
        let dir = self.root.join(org.to_string());
        tokio::fs::create_dir_all(&dir).await?;
        let tmp = dir.join(format!(".tmp-{}", uuid::Uuid::now_v7()));
        let file = tokio::fs::File::create(&tmp).await?;
        Ok(Box::new(FsWriter {
            root: self.root.clone(),
            org,
            tmp,
            file: Some(file),
            hasher: Sha256::new(),
            size: 0,
        }))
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
    async fn streamed_blobs_match_put() {
        let (dir, store) = store();
        let org = OrgId::generate();
        let mut writer = store.writer(org).await.unwrap();
        for chunk in [&b"hel"[..], b"", b"lo"] {
            writer.write(chunk).await.unwrap();
        }
        let (hash, size) = writer.finish().await.unwrap();
        assert_eq!((hash.clone(), size), (hash_of(b"hello"), 5));
        assert_eq!(store.get(org, &hash).await.unwrap(), b"hello");

        // The same content again, then an abandoned writer: neither leaves a
        // temporary file behind.
        let mut again = store.writer(org).await.unwrap();
        again.write(b"hello").await.unwrap();
        assert_eq!(again.finish().await.unwrap().0, hash);
        let mut abandoned = store.writer(org).await.unwrap();
        abandoned.write(b"partial").await.unwrap();
        drop(abandoned);
        let leftovers = std::fs::read_dir(dir.path().join(org.to_string()))
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".tmp")
            })
            .count();
        assert_eq!(leftovers, 0);
    }

    #[tokio::test]
    async fn default_writer_buffers_into_put() {
        struct Memory(std::sync::Mutex<Vec<Vec<u8>>>);
        #[async_trait]
        impl BlobStore for Memory {
            async fn put(&self, _: OrgId, data: Arc<Vec<u8>>) -> Result<BlobHash> {
                self.0.lock().unwrap().push(data.to_vec());
                Ok(hash_of(&data))
            }
            async fn get(&self, _: OrgId, hash: &BlobHash) -> Result<Vec<u8>> {
                Err(BlobError::NotFound(hash.clone()))
            }
        }
        let store = Memory(std::sync::Mutex::new(Vec::new()));
        let mut writer = store.writer(OrgId::generate()).await.unwrap();
        writer.write(b"ab").await.unwrap();
        writer.write(b"c").await.unwrap();
        assert_eq!(writer.finish().await.unwrap(), (hash_of(b"abc"), 3));
        assert_eq!(*store.0.lock().unwrap(), vec![b"abc".to_vec()]);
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
