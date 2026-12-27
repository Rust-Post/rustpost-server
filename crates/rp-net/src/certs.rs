//! The certificate every TLS listener serves (docs/acme.md 5.3).
//!
//! One [`CertStore`] per process holds the served chain and key. Every
//! listener's `ServerConfig` resolves its certificate through it, so a new
//! certificate reaches every listener at once, without a restart.
//!
//! The rules the store keeps, under any interleaving of `install` calls and
//! handshakes:
//!
//! 1. Something valid is always served. Once the store serves a
//!    certificate, it replaces it only with a chain that parses, whose
//!    private key matches the server certificate, that is valid at the
//!    moment of the install, and that names the hostname when the store
//!    was given one. An install that fails any check changes nothing.
//! 2. Older is never newer. An install is taken only when its generation
//!    is higher than the served one; an equal or lower one changes
//!    nothing. The check and the swap happen under one lock, so two
//!    installs racing end with the higher generation served.
//! 3. A handshake that starts after `install` returned gets that
//!    certificate or a newer one. Connections already open keep the
//!    certificate they were made with. No TLS session is resumed (no
//!    session cache, no tickets): a resumed handshake would skip the
//!    certificate and keep the client on the one it saw first. A full
//!    handshake costs one signature more, which a mail server can afford.
//!
//! The first certificate (from the `[tls]` files, or what the database
//! holds when the server starts) is taken as it is: refusing to start with
//! an expired certificate would serve nothing at all, which is worse.

use crate::cms;
use anyhow::Context;
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, NoServerSessionStorage, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::path::Path;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_rustls::TlsAcceptor;

/// The current time, Unix seconds. Tests set their own.
pub type Clock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The one crypto provider of the process (`aws-lc-rs`).
pub(crate) fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .clone()
}

fn system_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Why a certificate cannot be served.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct CertError(pub String);

impl CertError {
    fn new(why: impl std::fmt::Display) -> Self {
        Self(why.to_string())
    }
}

/// Why [`CertStore::install`] left the served certificate as it was.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum InstallError {
    /// Rule 2: the store already serves this generation or a newer one.
    #[error("generation {offered} is not newer than the served {served}")]
    Stale { offered: i64, served: i64 },
    /// Rule 1: the chain or the key does not pass the checks.
    #[error("certificate refused: {0}")]
    Invalid(#[from] CertError),
}

/// A certificate as served, with what the rest of the server reads of it.
#[derive(Debug)]
pub struct Served {
    /// The database's generation; 0 for a certificate that is not from the
    /// database (the `[tls]` files).
    pub generation: i64,
    pub key: Arc<CertifiedKey>,
    /// DER, server certificate first.
    pub chain: Vec<Vec<u8>>,
    /// dNSName entries of the server certificate, lowercase.
    pub names: Vec<String>,
    /// Unix seconds; 0 when the certificate could not be read for them.
    pub not_before: i64,
    pub not_after: i64,
    /// How a CMS signature names the certificate; `None` when it could not
    /// be read.
    pub(crate) signer: Option<Signer>,
}

/// The issuer and serial number of the server certificate, DER.
#[derive(Debug)]
pub(crate) struct Signer {
    pub issuer: Vec<u8>,
    pub serial: Vec<u8>,
    pub self_signed: bool,
}

/// What the server certificate says about itself.
struct Leaf {
    names: Vec<String>,
    not_before: i64,
    not_after: i64,
    signer: Option<Signer>,
}

fn read_leaf(der: &[u8]) -> Result<Leaf, CertError> {
    let facts = rp_acme::x509::certificate_facts(der).map_err(CertError::new)?;
    Ok(Leaf {
        names: facts.names,
        not_before: facts.not_before,
        not_after: facts.not_after,
        signer: Some(Signer {
            issuer: facts.issuer_der,
            serial: facts.serial_der,
            self_signed: facts.self_signed,
        }),
    })
}

/// Whether `name` is one of `names`, where `*.` covers one label.
pub fn names_cover(names: &[String], name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    names.iter().any(|candidate| {
        let candidate = candidate.trim_end_matches('.').to_ascii_lowercase();
        match candidate.strip_prefix("*.") {
            Some(parent) => name
                .split_once('.')
                .is_some_and(|(label, rest)| !label.is_empty() && rest == parent),
            None => candidate == name,
        }
    })
}

/// A chain and key as rustls signs with them, without any check but what
/// `with_single_cert` does (the key matches, when that can be told).
fn certified(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<CertifiedKey, CertError> {
    if chain.is_empty() {
        return Err(CertError::new("the chain holds no certificate"));
    }
    CertifiedKey::from_der(chain, key, &provider()).map_err(CertError::new)
}

impl Served {
    /// The first certificate: taken as `with_single_cert` would take it.
    fn first(
        generation: i64,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, CertError> {
        let key = certified(chain, key)?;
        let chain: Vec<Vec<u8>> = key.cert.iter().map(|der| der.to_vec()).collect();
        let leaf = read_leaf(&chain[0]).unwrap_or(Leaf {
            names: Vec::new(),
            not_before: 0,
            not_after: 0,
            signer: None,
        });
        Ok(Self {
            generation,
            key: Arc::new(key),
            chain,
            names: leaf.names,
            not_before: leaf.not_before,
            not_after: leaf.not_after,
            signer: leaf.signer,
        })
    }

    /// A replacement: every check of rule 1.
    fn checked(
        generation: i64,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        hostname: Option<&str>,
        now: i64,
    ) -> Result<Self, CertError> {
        // Every certificate of the chain goes to the clients, so every one
        // must parse; the server certificate is read below.
        for (index, der) in chain.iter().enumerate().skip(1) {
            rp_acme::x509::certificate_facts(der).map_err(|error| {
                CertError(format!("certificate {} of the chain: {error}", index + 1))
            })?;
        }
        let signing = provider()
            .key_provider
            .load_private_key(key)
            .map_err(CertError::new)?;
        // Refuses an empty chain too.
        let key = CertifiedKey::new(chain, signing);
        key.keys_match()
            .map_err(|error| CertError(format!("the key is not the certificate's: {error}")))?;
        let chain: Vec<Vec<u8>> = key.cert.iter().map(|der| der.to_vec()).collect();
        let leaf = read_leaf(&chain[0])?;
        if now < leaf.not_before {
            return Err(CertError::new("the certificate is not valid yet"));
        }
        if now > leaf.not_after {
            return Err(CertError::new("the certificate has expired"));
        }
        if let Some(hostname) = hostname
            && !names_cover(&leaf.names, hostname)
        {
            return Err(CertError(format!(
                "the certificate does not name {hostname}"
            )));
        }
        Ok(Self {
            generation,
            key: Arc::new(key),
            chain,
            names: leaf.names,
            not_before: leaf.not_before,
            not_after: leaf.not_after,
            signer: leaf.signer,
        })
    }
}

fn pem_chain(pem: &str) -> Result<Vec<CertificateDer<'static>>, CertError> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(CertError::new)
}

fn pkcs8(der: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(der.to_vec()))
}

/// The served certificate, behind one lock (module documentation).
pub struct CertStore {
    current: RwLock<Arc<Served>>,
    /// The name every replacement must cover (rule 1).
    hostname: Option<String>,
    clock: Clock,
}

impl std::fmt::Debug for CertStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertStore")
            .field("generation", &self.generation())
            .field("hostname", &self.hostname)
            .finish_non_exhaustive()
    }
}

impl CertStore {
    fn with_first(first: Served) -> Self {
        Self {
            current: RwLock::new(Arc::new(first)),
            hostname: None,
            clock: Arc::new(system_now),
        }
    }

    /// A store serving `chain` and `key` as generation `generation`. Fails
    /// only when the key cannot be used or is not the certificate's; an
    /// expired certificate is served (module documentation).
    pub fn new(
        generation: i64,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<Self, CertError> {
        Ok(Self::with_first(Served::first(generation, chain, key)?))
    }

    /// Like [`CertStore::new`], from a PEM chain and a PKCS #8 key (DER),
    /// as the database keeps them.
    pub fn from_pem(generation: i64, chain_pem: &str, pkcs8_der: &[u8]) -> Result<Self, CertError> {
        Self::new(generation, pem_chain(chain_pem)?, pkcs8(pkcs8_der))
    }

    /// The `[tls]` files, read once (generation 0). Accepts what
    /// `rustls::ConfigBuilder::with_single_cert` accepts.
    pub fn from_files(cert: &Path, key: &Path) -> anyhow::Result<Self> {
        let chain = CertificateDer::pem_file_iter(cert)
            .with_context(|| format!("reading {}", cert.display()))?
            .collect::<Result<Vec<_>, _>>()
            .with_context(|| format!("parsing {}", cert.display()))?;
        let key = PrivateKeyDer::from_pem_file(key)
            .with_context(|| format!("reading {}", key.display()))?;
        Ok(Self::new(0, chain, key)?)
    }

    /// A store serving a new self-signed certificate for `names`, valid
    /// from a day before `now` for `days` days (generation 0).
    pub fn self_signed(names: &[String], now: i64, days: i64) -> anyhow::Result<Self> {
        let key = rcgen::KeyPair::generate()?;
        let mut params = rcgen::CertificateParams::new(names.to_vec())?;
        if let Some(first) = names.first() {
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, first.as_str());
        }
        params.not_before = time::OffsetDateTime::from_unix_timestamp(now - 86_400)?;
        params.not_after = time::OffsetDateTime::from_unix_timestamp(now + days * 86_400)?;
        let cert = params.self_signed(&key)?;
        Ok(Self::new(
            0,
            vec![cert.der().clone()],
            pkcs8(&key.serialize_der()),
        )?)
    }

    /// Every later install must name `hostname` (rule 1).
    pub fn with_hostname(mut self, hostname: &str) -> Self {
        self.hostname = Some(hostname.to_owned());
        self
    }

    /// The clock the validity check reads.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Serves `chain` and `key` from now on, if `generation` is higher than
    /// the served one (rule 2) and they pass the checks of rule 1.
    /// Otherwise nothing changes.
    pub fn install(
        &self,
        generation: i64,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<(), InstallError> {
        let now = (self.clock)();
        let candidate = Served::checked(generation, chain, key, self.hostname.as_deref(), now)?;
        let mut current = self.current.write().unwrap_or_else(PoisonError::into_inner);
        if generation <= current.generation {
            return Err(InstallError::Stale {
                offered: generation,
                served: current.generation,
            });
        }
        *current = Arc::new(candidate);
        Ok(())
    }

    /// [`CertStore::install`] from a PEM chain and a PKCS #8 key (DER), as
    /// the database keeps them.
    pub fn install_pem(
        &self,
        generation: i64,
        chain_pem: &str,
        pkcs8_der: &[u8],
    ) -> Result<(), InstallError> {
        self.install(generation, pem_chain(chain_pem)?, pkcs8(pkcs8_der))
    }

    /// What is served now.
    pub fn current(&self) -> Arc<Served> {
        self.current
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn generation(&self) -> i64 {
        self.current().generation
    }

    /// The served chain, DER, server certificate first.
    pub fn chain(&self) -> Vec<Vec<u8>> {
        self.current().chain.clone()
    }

    /// The served certificate's DNS names, lowercase.
    pub fn names(&self) -> Vec<String> {
        self.current().names.clone()
    }

    /// Whether [`CertStore::sign_cms`] would sign now.
    pub fn can_sign_cms(&self) -> bool {
        cms::can_sign(&self.current(), (self.clock)())
    }

    /// `content` in a CMS `SignedData` (DER) signed with the served
    /// certificate; `None` when it is self-signed or not valid now, or its
    /// key is of another kind than P-256, P-384 and RSA.
    pub fn sign_cms(&self, content: &[u8]) -> Result<Option<Vec<u8>>, CertError> {
        cms::sign(&self.current(), content, (self.clock)())
    }

    /// A server configuration that reads its certificate through this
    /// store, offering `protocols` through ALPN.
    pub fn server_config(
        self: &Arc<Self>,
        protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<ServerConfig>, rustls::Error> {
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(self.clone());
        config.alpn_protocols = protocols;
        // Rule 3: nothing to resume from. Without a session store no
        // TLS 1.3 ticket is sent either (the ticketer is off by default).
        config.session_storage = Arc::new(NoServerSessionStorage {});
        Ok(Arc::new(config))
    }

    /// An acceptor for the mail listeners: no ALPN.
    pub fn acceptor(self: &Arc<Self>) -> Result<TlsAcceptor, rustls::Error> {
        self.acceptor_alpn(Vec::new())
    }

    /// An acceptor offering `protocols` through ALPN (HTTP: `h2`,
    /// `http/1.1`).
    pub fn acceptor_alpn(
        self: &Arc<Self>,
        protocols: Vec<Vec<u8>>,
    ) -> Result<TlsAcceptor, rustls::Error> {
        Ok(TlsAcceptor::from(self.server_config(protocols)?))
    }
}

impl ResolvesServerCert for CertStore {
    /// The served certificate, whatever the SNI says (docs/acme.md 4).
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current().key.clone())
    }
}
