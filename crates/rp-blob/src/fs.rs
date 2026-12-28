//! Blobs as files on a local filesystem, written with fsync.

use crate::{BlobError, BlobStore, BlobWriter, Result, checked, hash_of, hex};
use async_trait::async_trait;
use rp_core::{BlobHash, OrgId};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Stores blobs under `<root>/<org>/<aa>/<bb>/<hash>`.
pub struct FsBlobStore {
    root: PathBuf,
}

impl FsBlobStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn path_of(&self, org: OrgId, hash: &BlobHash) -> Result<PathBuf> {
        // The hash ends up in a path, so anything that is not hex is refused.
        let h = checked(hash)?;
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

/// What writing the first message of an organization needs of the root.
pub(crate) async fn sync_root(root: PathBuf) -> Result<()> {
    tokio::task::spawn_blocking(move || sync_dir(&root))
        .await
        .map_err(|error| BlobError::Backend(error.to_string()))?
        .map_err(|error| BlobError::Backend(format!("syncing the directory: {error}")))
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

    async fn exists(&self, org: OrgId, hash: &BlobHash) -> Result<bool> {
        let path = self.path_of(org, hash)?;
        Ok(tokio::fs::try_exists(&path).await?)
    }

    async fn delete(&self, org: OrgId, hash: &BlobHash) -> Result<()> {
        let path = self.path_of(org, hash)?;
        tokio::task::spawn_blocking(move || match std::fs::remove_file(&path) {
            Ok(()) => path.parent().map_or(Ok(()), sync_dir),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        })
        .await
        .map_err(std::io::Error::other)??;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suite::{self, Harness};

    struct Fs {
        dir: tempfile::TempDir,
        store: FsBlobStore,
    }

    impl Fs {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = FsBlobStore::new(dir.path());
            Self { dir, store }
        }

        fn file(&self, org: OrgId, hash: &BlobHash) -> PathBuf {
            let h = &hash.0;
            self.dir
                .path()
                .join(org.to_string())
                .join(&h[..2])
                .join(&h[2..4])
                .join(h)
        }
    }

    #[async_trait]
    impl Harness for Fs {
        fn store(&self) -> &dyn BlobStore {
            &self.store
        }

        async fn tamper(&self, org: OrgId, hash: &BlobHash, data: &[u8]) {
            std::fs::write(self.file(org, hash), data).unwrap();
        }

        async fn leftovers(&self, org: OrgId) -> usize {
            std::fs::read_dir(self.dir.path().join(org.to_string()))
                .unwrap()
                .filter(|e| {
                    e.as_ref()
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".tmp")
                })
                .count()
        }
    }

    #[tokio::test]
    async fn conformance() {
        suite::run(&Fs::new()).await;
    }

    #[tokio::test]
    async fn the_layout_is_org_then_hash() {
        // `rustpost blobs migrate` and docs/storage.md rely on this layout.
        let fs = Fs::new();
        let org = OrgId::generate();
        let hash = fs.store.put(org, Arc::new(b"x".to_vec())).await.unwrap();
        assert!(fs.file(org, &hash).is_file());
    }
}
