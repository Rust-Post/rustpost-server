//! Answers to ACME challenges (docs/acme.md 3): TLS-ALPN-01 (RFC 8737) on
//! the HTTP listener, and the key authorizations the HTTP-01 listener
//! serves.
//!
//! The rules, from docs/acme.md section 2, rule 5:
//!
//! 1. The challenge certificate is served only on a handshake whose ALPN
//!    list is exactly `acme-tls/1`, for the SNI name of a challenge pending
//!    at that moment (in this node's memory, or else in the fallback
//!    lookup). Any other handshake, `acme-tls/1` offered with other
//!    protocols included, gets the normal configuration.
//! 2. An `acme-tls/1` handshake with no pending challenge for its name, or
//!    without a name, is aborted: no certificate at all.
//! 3. On a challenge connection nothing is read or written after the
//!    handshake: it is closed at once.
//! 4. Only the HTTP listener answers challenges: the mail listeners use
//!    plain `TlsAcceptor`s, which never look at [`Challenges`].
//! 5. Every lookup ends: the fallback lookup has a time limit, and the
//!    listener's handshake timeout covers the whole handshake.

use async_trait::async_trait;
use rp_store::tls::{ChallengeKind, TlsStore};
use rustls::ServerConfig;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::server::TlsStream;
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};

/// The ALPN protocol of TLS-ALPN-01 (RFC 8737, section 6.2).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// How long a fallback lookup may take (rule 5).
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Where a node looks for answers it does not hold in memory: the
/// database, so that any node can answer once there are several. A failed
/// lookup answers `None`; the authority asks again.
#[async_trait]
pub trait ChallengeLookup: Send + Sync {
    /// The key authorization of a pending TLS-ALPN-01 challenge for `name`
    /// (lowercase, no trailing dot).
    async fn tls_alpn(&self, name: &str) -> Option<String>;
    /// The key authorization of a pending HTTP-01 challenge for `token`.
    async fn http(&self, token: &str) -> Option<String>;
}

/// No fallback: only what this node holds in memory is answered.
pub struct NoLookup;

#[async_trait]
impl ChallengeLookup for NoLookup {
    async fn tls_alpn(&self, _name: &str) -> Option<String> {
        None
    }

    async fn http(&self, _token: &str) -> Option<String> {
        None
    }
}

/// The fallback lookup in the store (`TlsStore::challenges_for` and
/// `TlsStore::http_challenge`), which leave out expired answers and those
/// of older epochs.
pub struct StoreChallenges {
    store: Arc<dyn TlsStore>,
}

impl StoreChallenges {
    pub fn new(store: Arc<dyn TlsStore>) -> Self {
        Self { store }
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

#[async_trait]
impl ChallengeLookup for StoreChallenges {
    async fn tls_alpn(&self, name: &str) -> Option<String> {
        match self
            .store
            .challenges_for(name, ChallengeKind::TlsAlpn01, now())
            .await
        {
            // The newest epoch, then the one that lives longest: the
            // controller's latest answer.
            Ok(found) => found
                .into_iter()
                .max_by_key(|challenge| (challenge.epoch, challenge.expires_at))
                .map(|challenge| challenge.key_authorization),
            Err(error) => {
                tracing::warn!(%error, name, "looking up a tls-alpn-01 challenge failed");
                None
            }
        }
    }

    async fn http(&self, token: &str) -> Option<String> {
        match self.store.http_challenge(token, now()).await {
            Ok(found) => found.map(|challenge| challenge.key_authorization),
            Err(error) => {
                tracing::warn!(%error, "looking up an http-01 challenge failed");
                None
            }
        }
    }
}

struct Pending {
    kind: ChallengeKind,
    name: String,
    token: String,
    key_authorization: String,
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

struct ChallengesInner {
    /// In publishing order: the last one for a name wins.
    pending: Mutex<Vec<Pending>>,
    lookup: Arc<dyn ChallengeLookup>,
    /// The fallback lookup's time limit (rule 5).
    limit: Duration,
}

/// This node's challenge answers: what the controller publishes (it is the
/// controller's [`rp_acme::Responder`]), with a fallback lookup for the
/// answers other nodes published. Clones share the answers.
#[derive(Clone)]
pub struct Challenges {
    inner: Arc<ChallengesInner>,
}

impl Default for Challenges {
    fn default() -> Self {
        Self::new()
    }
}

impl Challenges {
    /// Memory only.
    pub fn new() -> Self {
        Self::with_lookup(Arc::new(NoLookup))
    }

    /// Memory first, then `lookup`, within [`LOOKUP_TIMEOUT`].
    pub fn with_lookup(lookup: Arc<dyn ChallengeLookup>) -> Self {
        Self::with_lookup_limit(lookup, LOOKUP_TIMEOUT)
    }

    /// Memory first, then `lookup`, which gets `limit` to answer.
    pub fn with_lookup_limit(lookup: Arc<dyn ChallengeLookup>, limit: Duration) -> Self {
        Self {
            inner: Arc::new(ChallengesInner {
                pending: Mutex::new(Vec::new()),
                lookup,
                limit,
            }),
        }
    }

    /// How many answers this node holds.
    #[cfg(test)]
    pub(crate) fn pending_count(&self) -> usize {
        self.inner
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    fn in_memory(&self, find: impl Fn(&Pending) -> bool) -> Option<String> {
        self.inner
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .rev()
            .find(|pending| find(pending))
            .map(|pending| pending.key_authorization.clone())
    }

    async fn fallback<F>(&self, kind: ChallengeKind, key: &str, lookup: F) -> Option<String>
    where
        F: Future<Output = Option<String>>,
    {
        match tokio::time::timeout(self.inner.limit, lookup).await {
            Ok(found) => found,
            Err(_) => {
                tracing::warn!(
                    kind = kind.as_str(),
                    key,
                    "looking up a challenge timed out"
                );
                None
            }
        }
    }

    /// The key authorization to answer a TLS-ALPN-01 handshake for `name`
    /// with, if one is pending.
    pub async fn tls_alpn_answer(&self, name: &str) -> Option<String> {
        let name = normalize(name);
        if let Some(found) = self
            .in_memory(|pending| pending.kind == ChallengeKind::TlsAlpn01 && pending.name == name)
        {
            return Some(found);
        }
        let lookup = self.inner.lookup.tls_alpn(&name);
        self.fallback(ChallengeKind::TlsAlpn01, &name, lookup).await
    }

    /// The key authorization of the HTTP-01 challenge `token`, if pending.
    pub async fn http_answer(&self, token: &str) -> Option<String> {
        if let Some(found) = self
            .in_memory(|pending| pending.kind == ChallengeKind::Http01 && pending.token == token)
        {
            return Some(found);
        }
        let lookup = self.inner.lookup.http(token);
        self.fallback(ChallengeKind::Http01, token, lookup).await
    }
}

impl rp_acme::Responder for Challenges {
    fn publish(&self, kind: ChallengeKind, name: &str, token: &str, key_authorization: &str) {
        let name = normalize(name);
        let mut pending = self
            .inner
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pending.retain(|p| !(p.kind == kind && p.name == name && p.token == token));
        pending.push(Pending {
            kind,
            name,
            token: token.to_owned(),
            key_authorization: key_authorization.to_owned(),
        });
    }

    fn withdraw(&self, kind: ChallengeKind, name: &str, token: &str) {
        let name = normalize(name);
        self.inner
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|p| !(p.kind == kind && p.name == name && p.token == token));
    }
}

/// The self-signed certificate of RFC 8737, section 3: `name` as its only
/// dNSName, the critical `acmeIdentifier` extension holding the SHA-256 of
/// the key authorization, offered with ALPN `acme-tls/1` only.
pub fn challenge_config(name: &str, key_authorization: &str) -> anyhow::Result<Arc<ServerConfig>> {
    let digest = Sha256::digest(key_authorization.as_bytes());
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()])?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    params.custom_extensions = vec![rcgen::CustomExtension::new_acme_identifier(&digest)];
    let key = rcgen::KeyPair::generate()?;
    let cert = params.self_signed(&key)?;
    let provider = crate::certs::provider();
    let signing = provider
        .key_provider
        .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            key.serialize_der(),
        )))?;
    // Not `with_single_cert`: its key check parses the certificate with
    // webpki, which refuses the critical extension it does not know.
    let certified = CertifiedKey::new(vec![cert.der().clone()], signing);
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    config.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
    Ok(Arc::new(config))
}

/// What [`HttpsAcceptor::accept`] made of a connection.
pub enum Accepted<IO> {
    /// A normal TLS connection, to serve HTTP on.
    Stream(Box<TlsStream<IO>>),
    /// A TLS-ALPN-01 challenge was answered and the connection closed.
    Challenge,
}

/// The HTTP listener's TLS: the normal configuration, and the TLS-ALPN-01
/// answers when challenges are given (module documentation).
#[derive(Clone)]
pub struct HttpsAcceptor {
    normal: TlsAcceptor,
    challenges: Option<Challenges>,
}

impl From<TlsAcceptor> for HttpsAcceptor {
    /// No challenges: every handshake gets `normal`.
    fn from(normal: TlsAcceptor) -> Self {
        Self {
            normal,
            challenges: None,
        }
    }
}

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why.to_owned())
}

impl HttpsAcceptor {
    pub fn with_challenges(normal: TlsAcceptor, challenges: Challenges) -> Self {
        Self {
            normal,
            challenges: Some(challenges),
        }
    }

    /// The server side of a handshake. Callers put their handshake timeout
    /// around it; it covers the challenge lookup too (rule 5).
    pub async fn accept<IO>(&self, io: IO) -> io::Result<Accepted<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let Some(challenges) = &self.challenges else {
            return Ok(Accepted::Stream(Box::new(self.normal.accept(io).await?)));
        };
        let start = LazyConfigAcceptor::new(rustls::server::Acceptor::default(), io).await?;
        let (acme, name) = {
            let hello = start.client_hello();
            let mut offered = hello.alpn().into_iter().flatten();
            // Rule 1: exactly one protocol, and it is acme-tls/1.
            let acme = offered.next() == Some(ACME_TLS_ALPN) && offered.next().is_none();
            (acme, hello.server_name().map(str::to_owned))
        };
        if !acme {
            let stream = start.into_stream(self.normal.config().clone()).await?;
            return Ok(Accepted::Stream(Box::new(stream)));
        }
        // Rule 2.
        let Some(name) = name else {
            return Err(refused("acme-tls/1 without a server name"));
        };
        let Some(key_authorization) = challenges.tls_alpn_answer(&name).await else {
            tracing::info!(
                name,
                "acme-tls/1 handshake without a pending challenge refused"
            );
            return Err(refused("acme-tls/1 without a pending challenge"));
        };
        let config = challenge_config(&name, &key_authorization).map_err(|error| {
            tracing::warn!(
                name,
                error = format!("{error:#}"),
                "cannot make the challenge certificate"
            );
            io::Error::other(format!("challenge certificate: {error:#}"))
        })?;
        let mut stream = start.into_stream(config).await?;
        // Rule 3: close_notify, and nothing read.
        let _ = stream.shutdown().await;
        Ok(Accepted::Challenge)
    }
}
