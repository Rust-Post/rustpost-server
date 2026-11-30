//! Blobs as objects in an S3 bucket, through `object_store`.
//!
//! Keys are `<prefix>/<org>/<aa>/<bb>/<hash>`, the filesystem backend's
//! layout, so a directory of blobs and a bucket of them line up file for
//! object. Streamed blobs larger than [`PART_SIZE`] go up as a multipart
//! upload to `<prefix>/.tmp/<uuid>` (their hash is only known at the end)
//! and are then copied to their address; smaller ones are buffered and
//! sent with one PUT.

use crate::config::{S3Config, S3Credentials};
use crate::{BlobError, BlobStore, BlobWriter, Result, checked, hash_of, hex};
use async_trait::async_trait;
use bytes::Bytes;
use object_store::aws::{AmazonS3, AmazonS3Builder};
use object_store::path::Path;
use object_store::{ClientOptions, MultipartUpload, ObjectStoreExt, PutPayload, RetryConfig};
use rp_core::{BlobHash, OrgId};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;

/// The size of each part of a multipart upload but the last, and the size
/// up to which a streamed blob is buffered and sent in one PUT. S3 wants
/// parts of at least 5 MiB, and R2 wants them all the same size.
pub const PART_SIZE: usize = 8 * 1024 * 1024;

/// AWS's default region, which S3-compatible services usually accept.
pub const DEFAULT_REGION: &str = "us-east-1";

/// Where streamed blobs wait for their hash, under the prefix. A bucket
/// lifecycle rule may expire objects here after a day (docs/storage.md).
const TMP: &str = ".tmp";

pub struct S3BlobStore {
    store: Arc<AmazonS3>,
    prefix: Option<String>,
}

impl S3BlobStore {
    /// Builds the client; nothing is sent until the first request.
    pub fn open(config: &S3Config, env: &dyn Fn(&str) -> Option<String>) -> Result<Self> {
        Self::build(config, env, RetryConfig::default())
    }

    /// For [`crate::check`]: fails fast instead of retrying for minutes.
    pub(crate) fn open_for_probe(
        config: &S3Config,
        env: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        let retry = RetryConfig {
            max_retries: 2,
            retry_timeout: Duration::from_secs(20),
            ..RetryConfig::default()
        };
        Self::build(config, env, retry)
    }

    fn build(
        config: &S3Config,
        env: &dyn Fn(&str) -> Option<String>,
        retry: RetryConfig,
    ) -> Result<Self> {
        let config = config.clone().validated()?;
        let region = config.region.as_deref().unwrap_or(DEFAULT_REGION);
        let path_style = config.path_style();
        let mut builder = AmazonS3Builder::new()
            .with_bucket_name(&config.bucket)
            .with_region(region)
            .with_retry(retry)
            .with_virtual_hosted_style_request(!path_style);
        let mut options = ClientOptions::new()
            .with_timeout(Duration::from_secs(120))
            .with_connect_timeout(Duration::from_secs(10));
        if let Some(endpoint) = &config.endpoint {
            if endpoint.starts_with("http://") {
                tracing::warn!(
                    %endpoint,
                    "[blobs.s3] endpoint is plain HTTP: message bodies and request \
                     signatures cross the network in clear"
                );
                options = options.with_allow_http(true);
            }
            // Virtual-hosted style with an endpoint wants the bucket in it.
            let endpoint = if path_style {
                endpoint.clone()
            } else {
                let (scheme, host) = endpoint.split_once("://").unwrap_or(("https", endpoint));
                format!("{scheme}://{}.{host}", config.bucket)
            };
            builder = builder.with_endpoint(endpoint);
        }
        builder = builder.with_client_options(options);
        match config.credentials(env)? {
            S3Credentials::Static {
                access_key_id,
                secret_access_key,
                session_token,
            } => {
                builder = builder
                    .with_access_key_id(access_key_id)
                    .with_secret_access_key(secret_access_key.expose());
                if let Some(token) = session_token {
                    builder = builder.with_token(token.expose());
                }
            }
            S3Credentials::Instance => {
                tracing::info!(
                    "[blobs.s3] has no credentials: using the instance's role (EC2 instance \
                     metadata)"
                );
            }
        }
        let store = builder
            .build()
            .map_err(|error| BlobError::Config(format!("[blobs.s3]: {error}")))?;
        Ok(Self {
            store: Arc::new(store),
            prefix: config.prefix,
        })
    }

    fn key(&self, org: OrgId, hash: &BlobHash) -> Result<Path> {
        let h = checked(hash)?;
        let relative = format!("{org}/{}/{}/{h}", &h[..2], &h[2..4]);
        Ok(self.under_prefix(&relative))
    }

    fn under_prefix(&self, relative: &str) -> Path {
        match &self.prefix {
            Some(prefix) => Path::from(format!("{prefix}/{relative}")),
            None => Path::from(relative),
        }
    }

    fn tmp_key(&self) -> Path {
        self.under_prefix(&format!("{TMP}/{}", uuid::Uuid::now_v7()))
    }

    /// The temporary objects, for the tests.
    #[cfg(test)]
    async fn tmp_objects(&self) -> usize {
        use object_store::ObjectStore;
        let listed = self
            .store
            .list_with_delimiter(Some(&self.under_prefix(TMP)))
            .await
            .unwrap();
        listed.objects.len()
    }

    async fn present(&self, key: &Path) -> Result<bool> {
        match self.store.head(key).await {
            Ok(_) => Ok(true),
            Err(object_store::Error::NotFound { .. }) => Ok(false),
            Err(error) => Err(backend(error)),
        }
    }
}

fn backend(error: object_store::Error) -> BlobError {
    BlobError::Backend(format!("S3: {error}"))
}

/// Lets a PUT send the caller's buffer without copying it.
struct Shared(Arc<Vec<u8>>);

impl AsRef<[u8]> for Shared {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

#[async_trait]
impl BlobStore for S3BlobStore {
    async fn put(&self, org: OrgId, data: Arc<Vec<u8>>) -> Result<BlobHash> {
        let hash = hash_of(&data);
        let key = self.key(org, &hash)?;
        // A HEAD costs less than sending the bytes again. Two writers of the
        // same content may both PUT; the bytes are the same, so either wins.
        if !self.present(&key).await? {
            let payload = PutPayload::from(Bytes::from_owner(Shared(data)));
            // S3 answers a PUT only once the object is stored durably.
            self.store.put(&key, payload).await.map_err(backend)?;
        }
        Ok(hash)
    }

    async fn get(&self, org: OrgId, hash: &BlobHash) -> Result<Vec<u8>> {
        let key = self.key(org, hash)?;
        let bytes = match self.store.get(&key).await {
            Ok(result) => result.bytes().await.map_err(backend)?,
            Err(object_store::Error::NotFound { .. }) => {
                return Err(BlobError::NotFound(hash.clone()));
            }
            Err(error) => return Err(backend(error)),
        };
        if hash_of(&bytes) != *hash {
            return Err(BlobError::Corrupt(hash.clone()));
        }
        Ok(Vec::from(bytes))
    }

    async fn writer(&self, org: OrgId) -> Result<Box<dyn BlobWriter + '_>> {
        Ok(Box::new(S3Writer {
            store: self,
            org,
            buffer: Vec::new(),
            upload: None,
            hasher: Sha256::new(),
            size: 0,
        }))
    }

    async fn exists(&self, org: OrgId, hash: &BlobHash) -> Result<bool> {
        let key = self.key(org, hash)?;
        self.present(&key).await
    }

    async fn delete(&self, org: OrgId, hash: &BlobHash) -> Result<()> {
        let key = self.key(org, hash)?;
        match self.store.delete(&key).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => Ok(()),
            Err(error) => Err(backend(error)),
        }
    }
}

/// A multipart upload in progress, to a temporary key.
struct Upload {
    key: Path,
    parts: Box<dyn MultipartUpload>,
}

/// Holds at most one part in memory. Until the content outgrows a part it
/// is only buffered, and `finish` sends it with one PUT.
struct S3Writer<'a> {
    store: &'a S3BlobStore,
    org: OrgId,
    buffer: Vec<u8>,
    upload: Option<Upload>,
    hasher: Sha256,
    size: u64,
}

impl S3Writer<'_> {
    async fn send_part(&mut self, part: Vec<u8>) -> Result<()> {
        if self.upload.is_none() {
            let key = self.store.tmp_key();
            let parts = self
                .store
                .store
                .put_multipart(&key)
                .await
                .map_err(backend)?;
            self.upload = Some(Upload { key, parts });
        }
        let Some(upload) = self.upload.as_mut() else {
            return Err(BlobError::Backend("multipart upload missing".into()));
        };
        upload
            .parts
            .put_part(PutPayload::from(part))
            .await
            .map_err(backend)
    }
}

impl Drop for S3Writer<'_> {
    /// An abandoned upload is aborted in the background, so its parts do
    /// not linger (and cost) in the bucket.
    fn drop(&mut self) {
        if let Some(mut upload) = self.upload.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                if let Err(error) = upload.parts.abort().await {
                    tracing::warn!(%error, key = %upload.key, "aborting an S3 upload failed");
                }
            });
        }
    }
}

#[async_trait]
impl BlobWriter for S3Writer<'_> {
    async fn write(&mut self, mut chunk: &[u8]) -> Result<()> {
        self.hasher.update(chunk);
        self.size += chunk.len() as u64;
        while !chunk.is_empty() {
            let room = PART_SIZE - self.buffer.len();
            let (now, later) = chunk.split_at(room.min(chunk.len()));
            self.buffer.extend_from_slice(now);
            chunk = later;
            // A full part only goes once more follows, so content of
            // exactly one part still takes the single PUT.
            if self.buffer.len() == PART_SIZE && !chunk.is_empty() {
                let part = std::mem::replace(&mut self.buffer, Vec::with_capacity(PART_SIZE));
                self.send_part(part).await?;
            }
        }
        // Keep the buffer from ever holding more than one part.
        if self.buffer.len() == PART_SIZE && self.upload.is_some() {
            let part = std::mem::replace(&mut self.buffer, Vec::with_capacity(PART_SIZE));
            self.send_part(part).await?;
        }
        Ok(())
    }

    async fn finish(mut self: Box<Self>) -> Result<(BlobHash, u64)> {
        let hash = hex(&std::mem::take(&mut self.hasher).finalize());
        let size = self.size;
        let buffer = std::mem::take(&mut self.buffer);
        let Some(mut upload) = self.upload.take() else {
            let stored = self.store.put(self.org, Arc::new(buffer)).await?;
            return Ok((stored, size));
        };
        let result = async {
            if !buffer.is_empty() {
                upload
                    .parts
                    .put_part(PutPayload::from(buffer))
                    .await
                    .map_err(backend)?;
            }
            upload.parts.complete().await.map_err(backend)?;
            let key = self.store.key(self.org, &hash)?;
            let copied = if self.store.present(&key).await? {
                Ok(())
            } else {
                // CopyObject, like PUT, answers once the copy is durable.
                self.store
                    .store
                    .copy(&upload.key, &key)
                    .await
                    .map_err(backend)
            };
            if let Err(error) = self.store.store.delete(&upload.key).await {
                tracing::warn!(%error, key = %upload.key, "deleting a temporary S3 object failed");
            }
            copied
        }
        .await;
        if result.is_err() {
            // The upload may still be open; aborting a completed one fails
            // harmlessly.
            let _ = upload.parts.abort().await;
        }
        result.map(|()| (hash, size))
    }
}

#[cfg(test)]
mod tests {
    //! Against a real S3-compatible service, when `RUSTPOST_TEST_S3_URL`
    //! names one (scripts/s3-test.sh starts SeaweedFS in Docker):
    //! `http://ACCESS_KEY:SECRET@127.0.0.1:8333/bucket`. The bucket must
    //! exist; each run writes under a prefix of its own and deletes it
    //! afterwards. Without the variable these tests say so and pass.

    use super::*;
    use crate::config::Secret;
    use crate::suite::{self, Harness};
    use object_store::ObjectStore;

    pub const URL_VAR: &str = "RUSTPOST_TEST_S3_URL";

    /// The S3 settings in `RUSTPOST_TEST_S3_URL`, under a fresh prefix.
    pub fn test_config() -> Option<S3Config> {
        let Ok(url) = std::env::var(URL_VAR) else {
            eprintln!("{URL_VAR} is not set: skipping the S3 backend tests");
            return None;
        };
        let (scheme, rest) = url.split_once("://").expect("scheme://");
        let (credentials, rest) = rest.split_once('@').expect("key:secret@host");
        let (key, secret) = credentials.split_once(':').expect("key:secret");
        let (host, bucket) = rest.split_once('/').expect("host/bucket");
        Some(S3Config {
            bucket: bucket.trim_end_matches('/').to_owned(),
            region: None,
            endpoint: Some(format!("{scheme}://{host}")),
            prefix: Some(format!("rp-test-{}", uuid::Uuid::now_v7().simple())),
            force_path_style: Some(true),
            access_key_id: Some(key.to_owned()),
            secret_access_key_file: None,
            secret_access_key: Some(Secret::new(secret)),
        })
    }

    struct S3 {
        store: S3BlobStore,
    }

    impl S3 {
        fn new(config: &S3Config) -> Self {
            Self {
                store: S3BlobStore::open(config, &|_| None).unwrap(),
            }
        }

        /// Deletes everything under the run's prefix.
        async fn clean(&self) {
            let mut pending = vec![self.store.prefix.clone().map(Path::from)];
            while let Some(prefix) = pending.pop() {
                let listed = self
                    .store
                    .store
                    .list_with_delimiter(prefix.as_ref())
                    .await
                    .unwrap();
                for object in listed.objects {
                    let _ = self.store.store.delete(&object.location).await;
                }
                pending.extend(listed.common_prefixes.into_iter().map(Some));
            }
        }
    }

    #[async_trait]
    impl Harness for S3 {
        fn store(&self) -> &dyn BlobStore {
            &self.store
        }

        async fn tamper(&self, org: OrgId, hash: &BlobHash, data: &[u8]) {
            let key = self.store.key(org, hash).unwrap();
            self.store
                .store
                .put(&key, PutPayload::from(data.to_vec()))
                .await
                .unwrap();
        }

        async fn leftovers(&self, _org: OrgId) -> usize {
            self.store.tmp_objects().await
        }
    }

    #[tokio::test]
    async fn conformance() {
        let Some(config) = test_config() else { return };
        let s3 = S3::new(&config);
        suite::run(&s3).await;
        s3.clean().await;
    }

    #[tokio::test]
    async fn keys_follow_the_filesystem_layout() {
        let Some(config) = test_config() else { return };
        let s3 = S3::new(&config);
        let org = OrgId::generate();
        let hash = s3.store.put(org, Arc::new(b"x".to_vec())).await.unwrap();
        let h = &hash.0;
        let expected = format!(
            "{}/{org}/{}/{}/{h}",
            config.prefix.as_deref().unwrap(),
            &h[..2],
            &h[2..4]
        );
        let head = s3.store.store.head(&Path::from(expected)).await;
        assert!(head.is_ok(), "{head:?}");
        s3.clean().await;
    }

    #[tokio::test]
    async fn check_passes_and_refuses() {
        let Some(config) = test_config() else { return };
        let probe = crate::check(&crate::Backend::S3(config.clone()))
            .await
            .unwrap();
        assert_eq!(probe.backend, "s3");
        // Nothing is left behind.
        let s3 = S3::new(&config);
        let listed = s3
            .store
            .store
            .list_with_delimiter(config.prefix.clone().map(Path::from).as_ref())
            .await
            .unwrap();
        assert!(listed.objects.is_empty() && listed.common_prefixes.len() <= 1);
        s3.clean().await;

        // A wrong secret is refused, and the secret is nowhere in the
        // message. (A missing bucket is not tested: some services, SeaweedFS
        // among them, create it on the first PUT of an admin key.)
        let wrong = S3Config {
            secret_access_key: Some(Secret::new("definitely-wrong-secret")),
            ..config
        };
        let error = crate::check(&crate::Backend::S3(wrong))
            .await
            .unwrap_err()
            .to_string();
        assert!(!error.contains("definitely-wrong-secret"), "{error}");
    }
}
