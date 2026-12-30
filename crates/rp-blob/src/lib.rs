//! Immutable, content-addressed message storage (docs/storage.md).
//!
//! The durability contract: when `put` returns, the bytes survive a power
//! cut. The filesystem backend implements this itself because
//! `object_store`'s local backend does not fsync by default; the S3 backend
//! gets it from the service, which answers a PUT only once the object is
//! stored durably.
//!
//! Blobs are addressed by organization and SHA-256 hash, never by a path
//! or URL, so the database holds nothing that ties it to one backend and
//! `rustpost blobs migrate` can move them without touching a row.

mod config;
mod fs;
mod s3;
#[cfg(test)]
mod suite;

pub use config::{Backend, BlobsConfig, FsConfig, S3Config, S3Credentials, Secret};
pub use fs::FsBlobStore;
pub use s3::S3BlobStore;

use async_trait::async_trait;
use rp_core::{BlobHash, OrgId};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BlobError {
    #[error("blob not found: {0}")]
    NotFound(BlobHash),
    #[error("blob integrity check failed: {0}")]
    Corrupt(BlobHash),
    #[error("invalid blob hash")]
    InvalidHash,
    /// The configuration cannot work: a missing setting, a credential that
    /// cannot be read. Says which in a sentence for the operator.
    #[error("{0}")]
    Config(String),
    /// The backend failed: a network error, a refused request.
    #[error("{0}")]
    Backend(String),
    /// The backend cannot do this.
    #[error("not supported by this blob store")]
    Unsupported,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, BlobError>;

#[async_trait]
pub trait BlobStore: Send + Sync + 'static {
    /// Durably stores `data`, returning its hash. Storing the same content
    /// twice is a no-op.
    async fn put(&self, org: OrgId, data: Arc<Vec<u8>>) -> Result<BlobHash>;

    /// The blob's bytes, after checking that they still hash to `hash`.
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

    /// Whether the blob is stored, without reading it. The default reads
    /// it.
    async fn exists(&self, org: OrgId, hash: &BlobHash) -> Result<bool> {
        match self.get(org, hash).await {
            Ok(_) => Ok(true),
            Err(BlobError::NotFound(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Removes a blob; removing one that is not there succeeds. Only the
    /// backend probe ([`check`]) and, later, garbage collection call this:
    /// the caller must know that no row refers to the blob any more.
    async fn delete(&self, _org: OrgId, _hash: &BlobHash) -> Result<()> {
        Err(BlobError::Unsupported)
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

fn hex(digest: &[u8]) -> BlobHash {
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hex.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        hex.push(char::from_digit((byte & 0xf) as u32, 16).unwrap_or('0'));
    }
    BlobHash(hex)
}

/// The hash as it may appear in a path or key: 64 lowercase-or-uppercase
/// hex digits, nothing else.
fn checked(hash: &BlobHash) -> Result<&str> {
    let h = hash.0.as_str();
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(BlobError::InvalidHash);
    }
    Ok(h)
}

/// The blob store a configuration describes. Credentials are resolved now,
/// from the environment and the files the configuration names.
pub fn open(backend: &Backend) -> Result<Arc<dyn BlobStore>> {
    Ok(match backend {
        Backend::Fs(fs) => Arc::new(FsBlobStore::new(&fs.path)),
        Backend::S3(s3) => Arc::new(S3BlobStore::open(s3, &config::process_env)?),
    })
}

/// The organization probes write under. No real organization has the nil
/// id, and the probe's content is random, so it collides with nothing.
pub const PROBE_ORG: OrgId = OrgId(uuid::Uuid::nil());

/// How long [`check`] waits for the whole round trip.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(30);
/// How much longer [`check`] waits for its files to go.
const CLEANUP_TIMEOUT: Duration = Duration::from_secs(3);

/// What [`check`] found.
#[derive(Clone, Debug)]
pub struct Probe {
    /// `fs` or `s3`.
    pub backend: &'static str,
    /// Where blobs go: the directory, or `s3://bucket/prefix` and the
    /// endpoint. Never a credential.
    pub location: String,
    /// The time the round trip took.
    pub elapsed: Duration,
}

/// Probes a backend the way the server will use it: writes a small random
/// blob, reads it back, checks its hash, and deletes it again. The setup
/// wizard's "Test" button and `rustpost setup` run this before they write
/// a configuration.
pub async fn check(backend: &Backend) -> Result<Probe> {
    let started = Instant::now();
    let (store, scratch): (Arc<dyn BlobStore>, _) = match backend {
        // In a directory of its own: probes at the same time would remove
        // each other's.
        Backend::Fs(fs) => {
            let scratch = fs.path.join(format!(".probe-{}", uuid::Uuid::now_v7()));
            (Arc::new(FsBlobStore::new(&scratch)), Some(scratch))
        }
        Backend::S3(s3) => (
            Arc::new(S3BlobStore::open_for_probe(s3, &config::process_env)?),
            None,
        ),
    };
    let result = tokio::time::timeout(CHECK_TIMEOUT, async {
        probe(store.as_ref()).await?;
        // The probe's directories are synced up to its own; a message's are
        // up to the root, which the server must be able to open.
        if let Backend::Fs(fs) = backend {
            fs::sync_root(fs.path.clone()).await?;
        }
        Ok::<_, BlobError>(())
    })
    .await;
    if let Some(scratch) = scratch {
        // Only what the probe made is in there. What a disk that failed it
        // does not let go of stays, under a name that says what it is.
        within(CLEANUP_TIMEOUT, move || {
            let _ = std::fs::remove_dir_all(scratch);
        })
        .await;
    }
    result.map_err(|_| {
        BlobError::Backend(format!(
            "no answer within {} seconds",
            CHECK_TIMEOUT.as_secs()
        ))
    })??;
    Ok(Probe {
        backend: backend.name(),
        location: backend.location(),
        elapsed: started.elapsed(),
    })
}

/// Runs `work` on a thread and waits for it no longer than `limit`: it goes
/// on alone after that.
async fn within(limit: Duration, work: impl FnOnce() + Send + 'static) {
    let _ = tokio::time::timeout(limit, tokio::task::spawn_blocking(work)).await;
}

async fn probe(store: &dyn BlobStore) -> Result<()> {
    let mut data = vec![0u8; 1024];
    getrandom::fill(&mut data).map_err(|e| BlobError::Backend(e.to_string()))?;
    data.extend_from_slice(b"\r\nRustPost blob store probe; safe to delete.\r\n");
    let expected = hash_of(&data);
    let hash = store.put(PROBE_ORG, Arc::new(data.clone())).await?;
    let result = async {
        if hash != expected {
            return Err(BlobError::Corrupt(hash.clone()));
        }
        let back = store.get(PROBE_ORG, &hash).await?;
        if back != data {
            return Err(BlobError::Corrupt(hash.clone()));
        }
        if !store.exists(PROBE_ORG, &hash).await? {
            return Err(BlobError::Backend(
                "the probe was written but is not listed".into(),
            ));
        }
        Ok(())
    }
    .await;
    // Deleted whatever happened, and a failure here is a failure too: the
    // server never deletes, but garbage collection will.
    let deleted = store.delete(PROBE_ORG, &hash).await;
    result?;
    deleted?;
    if store.exists(PROBE_ORG, &hash).await? {
        return Err(BlobError::Backend("the probe could not be deleted".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A store that says it did what it did not.
    struct Liar {
        blobs: std::sync::Mutex<Option<Arc<Vec<u8>>>>,
        lie: &'static str,
    }

    #[async_trait]
    impl BlobStore for Liar {
        async fn put(&self, _: OrgId, data: Arc<Vec<u8>>) -> Result<BlobHash> {
            let hash = hash_of(if self.lie == "hash" { b"other" } else { &data });
            *self.blobs.lock().unwrap() = Some(data);
            Ok(hash)
        }

        async fn get(&self, _: OrgId, hash: &BlobHash) -> Result<Vec<u8>> {
            match &*self.blobs.lock().unwrap() {
                Some(_) if self.lie == "content" => Ok(b"other".to_vec()),
                Some(data) => Ok(data.to_vec()),
                None => Err(BlobError::NotFound(hash.clone())),
            }
        }

        async fn delete(&self, _: OrgId, _: &BlobHash) -> Result<()> {
            if self.lie != "kept" {
                *self.blobs.lock().unwrap() = None;
            }
            if self.lie == "delete" {
                return Err(BlobError::Backend("denied".into()));
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn the_probe_believes_nothing() {
        for (lie, passes) in [
            ("", true),
            ("hash", false),
            ("content", false),
            ("delete", false),
            ("kept", false),
        ] {
            let blobs = std::sync::Mutex::new(None);
            let result = probe(&Liar { blobs, lie }).await;
            assert_eq!(result.is_ok(), passes, "{lie}: {result:?}");
        }
    }

    #[test]
    fn a_stuck_cleanup_is_left_behind() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let started = Instant::now();
        runtime.block_on(within(Duration::from_millis(50), || {
            std::thread::sleep(Duration::from_secs(20));
        }));
        runtime.shutdown_background();
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_root_that_cannot_be_synced_fails_the_check() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("blobs");
        let mode = |mode| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode));
        std::fs::create_dir(&path).unwrap();
        // Entries can be made in it, but it cannot be opened.
        mode(0o300).unwrap();
        // Root opens it all the same.
        let opens = std::fs::File::open(&path).is_ok();
        let backend = Backend::Fs(FsConfig { path: path.clone() });
        let checked = check(&backend).await;
        mode(0o700).unwrap();
        assert_eq!(checked.is_ok(), opens);
        assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn checks_at_once_do_not_disturb_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let backend = Arc::new(Backend::Fs(FsConfig {
            path: dir.path().join("blobs"),
        }));
        for _ in 0..25 {
            let checks: Vec<_> = (0..8)
                .map(|_| {
                    let backend = backend.clone();
                    tokio::spawn(async move { check(&backend).await })
                })
                .collect();
            for check in checks {
                check.await.unwrap().unwrap();
            }
        }
        let left = std::fs::read_dir(dir.path().join("blobs")).unwrap().count();
        assert_eq!(left, 0);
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
        // The defaults of the newer methods.
        assert!(
            !store
                .exists(OrgId::generate(), &hash_of(b"x"))
                .await
                .unwrap()
        );
        assert!(matches!(
            store.delete(OrgId::generate(), &hash_of(b"x")).await,
            Err(BlobError::Unsupported)
        ));
    }

    #[tokio::test]
    async fn check_probes_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let backend = Backend::Fs(FsConfig {
            path: dir.path().join("blobs"),
        });
        let probe = check(&backend).await.unwrap();
        assert_eq!(probe.backend, "fs");
        assert!(probe.location.contains("blobs"), "{}", probe.location);
        // Nothing is left behind but empty directories.
        let leftovers = walk(&dir.path().join("blobs"));
        assert!(leftovers.is_empty(), "{leftovers:?}");

        // A path that cannot be a directory fails with a reason.
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        let error = check(&Backend::Fs(FsConfig { path: file }))
            .await
            .unwrap_err();
        assert!(matches!(error, BlobError::Io(_)), "{error}");
    }

    fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut files = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                files.extend(walk(&path));
            } else {
                files.push(path);
            }
        }
        files
    }
}
