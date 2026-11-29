//! The crypto domain (docs/crypto.md, section 3): the only API that reads
//! or changes crypto state. `rp-jmap` (the webmail API), `rp-http` (WKD) and
//! `rp-admin-api` are thin layers over it.
//!
//! The server never sees a private key, a passphrase or a plaintext: it
//! stores public keys and passphrase-protected bundles, checks what users
//! publish, publishes it (WKD, the directory), looks recipients' keys up
//! for the browser, collects Autocrypt keys and relays PKI fetches. Every
//! fact about a key is read from the key here, never taken from a client.

mod asn1;
pub mod autocrypt;
pub mod directory;
pub mod fetch;
mod lookup;
pub mod openpgp;
mod pki;
#[cfg(test)]
mod testutil;
mod time;
mod types;
pub mod wkd;
mod worker;
pub mod x509;

pub use directory::{ContactKey, ContactOrigin, Directory, DirectoryKey};
pub use rp_store::crypto::{KIND_CRYPTO_KEY, KIND_CRYPTO_PEER_KEY, KIND_CRYPTO_SETTINGS};
pub use types::*;

use rp_core::{AccountId, Seq};
use rp_mail::{Mail, MailError, MemoryRateLimiter};
use rp_store::crypto::{self as rec, CryptoRefusal, CryptoStore, CryptoStoreError};
use rp_store::{Account, StoreError};
use rustls_pki_types::CertificateDer;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;

/// Own keys per account, both kinds (docs/crypto.md 2.4).
pub const MAX_KEYS: usize = 20;
/// A public key or certificate with its chain; also the escrow.
pub const MAX_KEY_SIZE: usize = 256 * 1024;
pub const MAX_PEER_KEYS: usize = 5000;
pub const MAX_PEER_KEY_SIZE: usize = 64 * 1024;
pub const MAX_LOOKUP_ADDRESSES: usize = 50;
pub const MAX_LOOKUP_FINGERPRINTS: usize = 10;
pub const MAX_PKI_REQUESTS: usize = 10;
pub const MAX_LABEL: usize = 100;
/// Revoked keys stay in WKD answers this long, so clients learn of it.
pub const WKD_REVOKED_FOR: i64 = 365 * 86_400;
/// The policy is read again after this long, as antispam does.
const POLICY_TTL: Duration = Duration::from_secs(30);

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Why a change was refused: the caller's mistake, not a failure. Each
/// protocol maps these to its own errors (docs/crypto.md 5.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    TooManyKeys,
    TooLarge,
    /// The key binds none of the account's addresses.
    NoOwnAddress,
    SecretPacketInPublic,
    UnprotectedSecret,
    /// An update or escrow with a different key.
    FingerprintMismatch,
    AlreadyExists {
        existing: KeyId,
    },
    EscrowDisabled,
    /// No usable encryption subkey, or no keyEncipherment/keyAgreement.
    CannotEncrypt,
    /// An S/MIME certificate whose EKU lacks emailProtection.
    NotEmailCert,
    TooManyPeerKeys,
    KeyserverDisabled,
    LookupDisabled,
    /// A peer key that binds no user ID with the given address.
    NoUserIdForEmail,
    /// A value outside what the property allows (named).
    InvalidValue(&'static str),
    /// More addresses, fingerprints or PKI requests than one call takes.
    RequestTooLarge,
    /// A trust root with this fingerprint exists.
    RootTaken,
    /// A trust root that has expired.
    RootExpired,
}

impl Refusal {
    /// The stable `crypto.*` code of the JMAP `description`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooManyKeys | Self::TooManyPeerKeys => "crypto.overQuota",
            Self::TooLarge => "crypto.tooLarge",
            Self::NoOwnAddress => "crypto.noOwnAddress",
            Self::SecretPacketInPublic => "crypto.secretInPublic",
            Self::UnprotectedSecret => "crypto.unprotectedSecret",
            Self::FingerprintMismatch => "crypto.fingerprintMismatch",
            Self::AlreadyExists { .. } => "crypto.alreadyExists",
            Self::EscrowDisabled => "crypto.escrowDisabled",
            Self::CannotEncrypt => "crypto.cannotEncrypt",
            Self::NotEmailCert => "crypto.notEmailCert",
            Self::KeyserverDisabled => "crypto.keyserverDisabled",
            Self::LookupDisabled => "crypto.lookupDisabled",
            Self::NoUserIdForEmail => "crypto.noUserIdForEmail",
            Self::InvalidValue(_) => "crypto.invalidValue",
            Self::RequestTooLarge => "crypto.requestTooLarge",
            Self::RootTaken => "root.taken",
            Self::RootExpired => "root.expired",
        }
    }
}

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("not found")]
    NotFound,
    #[error("forbidden")]
    Forbidden,
    #[error("refused: {0:?}")]
    Refused(Refusal),
    #[error("invalid key: {0}")]
    Invalid(KeyError),
    #[error(transparent)]
    Store(StoreError),
    #[error(transparent)]
    Mail(#[from] MailError),
}

pub type Result<T> = std::result::Result<T, CryptoError>;

impl From<CryptoStoreError> for CryptoError {
    fn from(error: CryptoStoreError) -> Self {
        match error {
            CryptoStoreError::Store(StoreError::NotFound(_)) => Self::NotFound,
            CryptoStoreError::Store(error) => Self::Store(error),
            CryptoStoreError::Refused(CryptoRefusal::TooManyKeys) => {
                Self::Refused(Refusal::TooManyKeys)
            }
            CryptoStoreError::Refused(CryptoRefusal::TooManyPeerKeys) => {
                Self::Refused(Refusal::TooManyPeerKeys)
            }
            CryptoStoreError::Refused(CryptoRefusal::AlreadyExists { existing }) => {
                Self::Refused(Refusal::AlreadyExists { existing })
            }
        }
    }
}

/// Inspection errors that are refusals of their own (docs/crypto.md 3.1).
fn key_error(error: KeyError) -> CryptoError {
    match error {
        KeyError::SecretPacketInPublic => CryptoError::Refused(Refusal::SecretPacketInPublic),
        KeyError::UnprotectedSecret => CryptoError::Refused(Refusal::UnprotectedSecret),
        KeyError::NotEmailCert => CryptoError::Refused(Refusal::NotEmailCert),
        KeyError::NoUserIdForAddress => CryptoError::Refused(Refusal::NoUserIdForEmail),
        other => CryptoError::Invalid(other),
    }
}

fn refused<T>(why: Refusal) -> Result<T> {
    Err(CryptoError::Refused(why))
}

pub struct Config {
    /// The authserv-id our Authentication-Results fields carry (Autocrypt
    /// trust).
    pub authserv_id: String,
    /// Lookups may reach loopback and private addresses. Tests only.
    pub allow_private_fetch: bool,
    /// Extra roots for lookups (tests, closed networks); webpki-roots
    /// otherwise.
    pub fetch_roots: Vec<CertificateDer<'static>>,
    /// Resolver for lookups; `None`: the system's.
    pub nameservers: Option<Vec<SocketAddr>>,
    /// Tests only: lookups connect to this port instead of 443 and 80.
    pub fetch_port: Option<u16>,
    /// The server's own addresses, which lookups never fetch from.
    pub own_addresses: Vec<IpAddr>,
    /// `https://keys.openpgp.org`; tests point it at a fake.
    pub keyserver: String,
}

impl Config {
    pub fn new(authserv_id: &str) -> Self {
        Self {
            authserv_id: authserv_id.to_owned(),
            allow_private_fetch: false,
            fetch_roots: Vec::new(),
            nameservers: None,
            fetch_port: None,
            own_addresses: Vec::new(),
            keyserver: "https://keys.openpgp.org".into(),
        }
    }
}

/// Per-node counters (docs/crypto.md 2.4).
pub(crate) struct Limits {
    pub lookups_minute: MemoryRateLimiter,
    pub lookups_hour: MemoryRateLimiter,
    pub pki_hour: MemoryRateLimiter,
}

#[derive(Clone)]
pub struct Crypto {
    pub(crate) store: Arc<dyn CryptoStore>,
    pub(crate) mail: Mail,
    pub(crate) fetcher: fetch::Fetcher,
    pub(crate) directory: Option<Arc<dyn Directory>>,
    pub(crate) config: Arc<Config>,
    pub(crate) limits: Arc<Limits>,
    policy: Arc<Mutex<Option<(Policy, Instant)>>>,
    /// The owner name of this node's leases.
    pub(crate) node: Arc<str>,
}

fn policy_from(record: rec::CryptoPolicyRecord) -> Policy {
    Policy {
        allow_escrow: record.allow_escrow,
        allow_external_lookup: record.allow_external_lookup,
        allow_keyserver: record.allow_keyserver,
        revision: record.revision,
        updated_at: record.updated_at,
    }
}

/// DER certificates concatenated (DER is self-delimiting), as `chain_data`.
fn join_chain(chain: &[Vec<u8>]) -> Option<Vec<u8>> {
    (!chain.is_empty()).then(|| chain.concat())
}

pub(crate) fn split_chain(data: Option<&[u8]>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = data.unwrap_or_default();
    while let Some((tlv, after)) = asn1::next(rest) {
        let len = rest.len() - after.len();
        out.push(rest[..len].to_vec());
        let _ = tlv;
        rest = after;
    }
    out
}

/// A public key as stored, with what inspection read from it.
pub(crate) struct Inspected {
    pub fingerprint: String,
    pub public: Vec<u8>,
    pub info: KeyInfo,
}

/// Inspects a public key of either kind; OpenPGP keys come back normalised,
/// certificates as DER.
pub(crate) fn inspect(kind: KeyKind, public: &[u8], now: i64) -> Result<Inspected> {
    match kind {
        KeyKind::OpenPgp => {
            let (info, normalised) = openpgp::inspect(public, now).map_err(key_error)?;
            let fingerprint = openpgp::fingerprint(&normalised).map_err(key_error)?;
            Ok(Inspected {
                fingerprint,
                public: normalised,
                info,
            })
        }
        KeyKind::Smime => {
            let der = x509::to_der(public).map_err(key_error)?;
            let info = x509::inspect(&der, now).map_err(key_error)?;
            Ok(Inspected {
                fingerprint: x509::fingerprint(&der),
                public: der,
                info,
            })
        }
    }
}

/// What is known of a stored key, read again from the key (expiry and
/// capabilities depend on the time), or from its columns if it no longer
/// parses.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stored_info(
    kind: KeyKind,
    public: &[u8],
    algorithm: &str,
    user_ids: &[String],
    created: i64,
    expires_at: Option<i64>,
    revoked_at: Option<i64>,
    now: i64,
) -> KeyInfo {
    match inspect(kind, public, now) {
        Ok(inspected) => inspected.info,
        Err(_) => KeyInfo {
            algorithm: algorithm.to_owned(),
            user_ids: user_ids.to_vec(),
            emails: user_ids
                .iter()
                .filter_map(|u| openpgp::user_id_address(u))
                .collect(),
            created_at: created,
            expires_at,
            revoked_at,
            can_encrypt: false,
            can_sign: false,
            version: if kind == KeyKind::Smime { 3 } else { 4 },
        },
    }
}

fn own_key(record: rec::CryptoKeyRecord, now: i64) -> OwnKey {
    let kind = KeyKind::parse(&record.kind).unwrap_or(KeyKind::OpenPgp);
    let info = stored_info(
        kind,
        &record.public_data,
        &record.algorithm,
        &record.user_ids,
        record.key_created_at,
        record.expires_at,
        record.revoked_at,
        now,
    );
    OwnKey {
        id: record.id,
        kind,
        fingerprint: record.fingerprint.clone(),
        chain: split_chain(record.chain_data.as_deref()),
        has_secret: record.has_secret(),
        info,
        addresses: record.addresses.iter().map(|a| a.address.clone()).collect(),
        is_default: record.is_default,
        publish: record.publish,
        label: record.label.clone(),
        added_at: record.added_at,
        updated_at: record.updated_at,
        modseq: record.modseq,
        public: record.public_data,
    }
}

pub(crate) fn peer_key(record: rec::PeerKeyRecord, now: i64) -> PeerKey {
    let kind = KeyKind::parse(&record.kind).unwrap_or(KeyKind::OpenPgp);
    let info = stored_info(
        kind,
        &record.public_data,
        "unknown",
        &[],
        0,
        record.expires_at,
        record.revoked_at,
        now,
    );
    PeerKey {
        id: record.id,
        kind,
        address: record.address.clone(),
        fingerprint: record.fingerprint.clone(),
        chain: split_chain(record.chain_data.as_deref()),
        source: PeerSource::parse(&record.source).unwrap_or(PeerSource::Import),
        verified: record.verified,
        info,
        autocrypt: record.autocrypt.as_ref().map(autocrypt_state),
        first_seen_at: record.first_seen_at,
        last_seen_at: record.last_seen_at,
        modseq: record.modseq,
        public: record.public_data,
    }
}

pub(crate) fn autocrypt_state(record: &rec::AutocryptRecord) -> AutocryptState {
    AutocryptState {
        last_seen: record.last_seen,
        autocrypt_timestamp: record.autocrypt_timestamp,
        prefer_encrypt: PreferEncrypt::parse(&record.prefer_encrypt),
    }
}

fn settings_from(record: rec::CryptoSettingsRecord) -> Settings {
    Settings {
        default_kind: KeyKind::parse(&record.default_kind).unwrap_or(KeyKind::OpenPgp),
        sign_by_default: record.sign_by_default,
        encrypt_by_default: record.encrypt_by_default,
        autocrypt_send: record.autocrypt_send,
        autocrypt_collect: record.autocrypt_collect,
        lookup_wkd: record.lookup_wkd,
        lookup_keyserver: record.lookup_keyserver,
        unlock_minutes: u32::try_from(record.unlock_minutes).unwrap_or(15),
        smime_hide_subject: record.smime_hide_subject,
        modseq: record.modseq,
    }
}

fn trust_root(record: rec::TrustRootRecord) -> TrustRoot {
    TrustRoot {
        id: record.id,
        fingerprint: record.fingerprint,
        subject: record.subject,
        der: record.der,
        not_after: record.not_after,
        note: record.note,
        created_at: record.created_at,
    }
}

impl Crypto {
    pub fn new(store: Arc<dyn CryptoStore>, mail: Mail, config: Config) -> anyhow::Result<Self> {
        let resolver: Arc<dyn fetch::Resolve> = match &config.nameservers {
            Some(servers) => Arc::new(fetch::HickoryResolve::with_nameservers(servers)?),
            None => Arc::new(fetch::HickoryResolve::system()?),
        };
        Self::with_resolver(store, mail, config, resolver)
    }

    /// With a resolver of the caller's (tests).
    pub fn with_resolver(
        store: Arc<dyn CryptoStore>,
        mail: Mail,
        config: Config,
        resolver: Arc<dyn fetch::Resolve>,
    ) -> anyhow::Result<Self> {
        let fetcher =
            fetch::Fetcher::new(resolver, &config.fetch_roots, config.allow_private_fetch)?
                .with_own_addresses(config.own_addresses.clone())
                .with_port_override(config.fetch_port);
        Ok(Self {
            store,
            mail,
            fetcher,
            directory: None,
            config: Arc::new(config),
            limits: Arc::new(Limits {
                lookups_minute: MemoryRateLimiter::new(30, Duration::from_secs(60)),
                lookups_hour: MemoryRateLimiter::new(300, Duration::from_secs(3600)),
                pki_hour: MemoryRateLimiter::new(120, Duration::from_secs(3600)),
            }),
            policy: Arc::new(Mutex::new(None)),
            node: format!("crypto-{}", uuid::Uuid::now_v7().simple()).into(),
        })
    }

    /// The seam to the contacts design (section 3.4). Without it, lookups
    /// skip contacts and GAL publication waits.
    pub fn with_directory(mut self, directory: Arc<dyn Directory>) -> Self {
        self.directory = Some(directory);
        self
    }

    /// Replaces the fetcher (tests: exempt addresses for a local server).
    pub fn with_fetcher(mut self, fetcher: fetch::Fetcher) -> Self {
        self.fetcher = fetcher;
        self
    }

    pub fn fetcher(&self) -> &fetch::Fetcher {
        &self.fetcher
    }

    /// The JMAP state of one kind of crypto object (`KIND_CRYPTO_*`).
    pub async fn state(&self, actor: &Account, kind: &str) -> Result<Seq> {
        Ok(self.store.crypto_state(actor.id, kind).await?)
    }

    /// The account's domains with WKD on (the session's `wkdDomains`).
    pub async fn wkd_domains(&self, actor: &Account) -> Result<Vec<String>> {
        Ok(self.store.account_wkd_domains(actor.id).await?)
    }

    // --- own keys --------------------------------------------------------

    pub async fn keys(&self, actor: &Account) -> Result<Vec<OwnKey>> {
        let now = unix_now();
        let records = self.store.crypto_keys(actor.id).await?;
        Ok(records.into_iter().map(|r| own_key(r, now)).collect())
    }

    pub async fn key(&self, actor: &Account, id: KeyId) -> Result<OwnKey> {
        let record = self
            .store
            .crypto_key(actor.id, id)
            .await?
            .ok_or(CryptoError::NotFound)?;
        Ok(own_key(record, unix_now()))
    }

    /// The address rows of a key: the account's addresses it binds, with
    /// what WKD serves for each. `NoOwnAddress` when there are none.
    async fn bindings(
        &self,
        actor: &Account,
        kind: KeyKind,
        inspected: &Inspected,
    ) -> Result<Vec<rec::KeyAddressRecord>> {
        let mine = self.store.crypto_account_addresses(actor.id).await?;
        let mut rows = Vec::new();
        for address in inspected.info.emails.iter().filter(|e| mine.contains(e)) {
            let Some((local, domain)) = wkd::split(address) else {
                continue;
            };
            let wkd_data = match kind {
                KeyKind::OpenPgp => {
                    Some(openpgp::for_address(&inspected.public, address).map_err(key_error)?)
                }
                KeyKind::Smime => None,
            };
            rows.push(rec::KeyAddressRecord {
                address: address.clone(),
                domain: domain.to_owned(),
                wkd_hash: wkd::hash(local),
                wkd_data,
            });
        }
        if rows.is_empty() {
            return refused(Refusal::NoOwnAddress);
        }
        Ok(rows)
    }

    /// The escrow must be a protected secret of this very key.
    async fn check_secret(
        &self,
        kind: KeyKind,
        fingerprint: &str,
        secret: &SecretBundle,
    ) -> Result<rec::SecretRecord> {
        if secret.data.len() > MAX_KEY_SIZE {
            return refused(Refusal::TooLarge);
        }
        if !self.policy().await?.allow_escrow {
            return refused(Refusal::EscrowDisabled);
        }
        match (kind, secret.format) {
            (KeyKind::OpenPgp, SecretFormat::OpenPgpTsk) => {
                openpgp::check_protected_secret(&secret.data).map_err(key_error)?;
                let public = openpgp::public_of_secret(&secret.data).map_err(key_error)?;
                if openpgp::fingerprint(&public).map_err(key_error)? != fingerprint {
                    return refused(Refusal::FingerprintMismatch);
                }
            }
            (KeyKind::Smime, SecretFormat::Pkcs12) => {
                // Whether the bundle holds this certificate's key cannot be
                // checked without the passphrase (docs/crypto.md 3.2).
                x509::check_protected_pkcs12(&secret.data).map_err(key_error)?;
            }
            _ => return refused(Refusal::InvalidValue("secretKey")),
        }
        Ok(rec::SecretRecord {
            format: secret.format.as_str().to_owned(),
            data: secret.data.clone(),
        })
    }

    fn check_chain(chain: &[Vec<u8>]) -> Result<Vec<Vec<u8>>> {
        chain
            .iter()
            .map(|cert| {
                let der = x509::to_der(cert).map_err(key_error)?;
                x509::ca_facts(&der).map_err(key_error)?;
                Ok(der)
            })
            .collect()
    }

    fn public_record(
        inspected: &Inspected,
        chain: &[Vec<u8>],
        addresses: Vec<rec::KeyAddressRecord>,
    ) -> rec::PublicKeyRecord {
        rec::PublicKeyRecord {
            public_data: inspected.public.clone(),
            chain_data: join_chain(chain),
            algorithm: inspected.info.algorithm.clone(),
            user_ids: inspected.info.user_ids.clone(),
            key_created_at: inspected.info.created_at,
            expires_at: inspected.info.expires_at,
            revoked_at: inspected.info.revoked_at,
            addresses,
        }
    }

    /// Inspects, checks the binding to the account's addresses, the escrow
    /// rules and the limits; stores; rebuilds the address rows; publishes.
    pub async fn add_key(&self, actor: &Account, new: NewKey) -> Result<OwnKey> {
        let now = unix_now();
        let size = new.public.len() + new.chain.iter().map(Vec::len).sum::<usize>();
        if size > MAX_KEY_SIZE {
            return refused(Refusal::TooLarge);
        }
        if new.label.chars().count() > MAX_LABEL {
            return refused(Refusal::InvalidValue("label"));
        }
        let inspected = inspect(new.kind, &new.public, now)?;
        if inspected.info.status(now) == KeyStatus::Active && !inspected.info.can_encrypt {
            return refused(Refusal::CannotEncrypt);
        }
        let chain = match new.kind {
            KeyKind::Smime => Self::check_chain(&new.chain)?,
            KeyKind::OpenPgp => Vec::new(),
        };
        let addresses = self.bindings(actor, new.kind, &inspected).await?;
        let secret = match &new.secret {
            Some(secret) => Some(
                self.check_secret(new.kind, &inspected.fingerprint, secret)
                    .await?,
            ),
            None => None,
        };
        let record = self
            .store
            .add_crypto_key(
                actor.id,
                rec::NewCryptoKeyRecord {
                    kind: new.kind.as_str().to_owned(),
                    fingerprint: inspected.fingerprint.clone(),
                    public: Self::public_record(&inspected, &chain, addresses),
                    secret,
                    is_default: new.is_default,
                    publish: new.publish,
                    label: new.label,
                    max_keys: MAX_KEYS as i64,
                    now,
                },
            )
            .await?;
        self.after_key_change(actor).await;
        Ok(own_key(record, now))
    }

    pub async fn update_key(
        &self,
        actor: &Account,
        id: KeyId,
        change: KeyChange,
    ) -> Result<OwnKey> {
        let now = unix_now();
        let current = self.key(actor, id).await?;
        let mut update = rec::CryptoKeyUpdate {
            is_default: change.is_default,
            publish: change.publish,
            now,
            ..rec::CryptoKeyUpdate::default()
        };
        if let Some(label) = change.label {
            if label.chars().count() > MAX_LABEL {
                return refused(Refusal::InvalidValue("label"));
            }
            update.label = Some(label);
        }
        if let Some(public) = &change.public {
            if public.len() + current.chain.iter().map(Vec::len).sum::<usize>() > MAX_KEY_SIZE {
                return refused(Refusal::TooLarge);
            }
            let inspected = inspect(current.kind, public, now)?;
            if inspected.fingerprint != current.fingerprint {
                return refused(Refusal::FingerprintMismatch);
            }
            let addresses = self.bindings(actor, current.kind, &inspected).await?;
            update.public = Some(Self::public_record(&inspected, &current.chain, addresses));
        }
        if let Some(secret) = &change.secret {
            update.secret = Some(match secret {
                Some(secret) => Some(
                    self.check_secret(current.kind, &current.fingerprint, secret)
                        .await?,
                ),
                None => None,
            });
        }
        let record = self.store.update_crypto_key(actor.id, id, update).await?;
        self.after_key_change(actor).await;
        Ok(own_key(record, now))
    }

    pub async fn remove_key(&self, actor: &Account, id: KeyId) -> Result<()> {
        self.store
            .remove_crypto_key(actor.id, id, unix_now())
            .await?;
        self.after_key_change(actor).await;
        Ok(())
    }

    /// The escrow. Only the owner, only on explicit request (JMAP
    /// `secretKey`).
    pub async fn secret(&self, actor: &Account, id: KeyId) -> Result<Option<SecretBundle>> {
        let Some(record) = self.store.crypto_key_secret(actor.id, id).await? else {
            return Ok(None);
        };
        Ok(
            SecretFormat::parse(&record.format).map(|format| SecretBundle {
                format,
                data: record.data,
            }),
        )
    }

    async fn after_key_change(&self, actor: &Account) {
        self.mail.publish(actor.id);
        if let Err(error) = self.publish_directory(actor).await {
            tracing::debug!(%error, "directory publication deferred");
        }
    }

    /// Replaces the account's keys in its directory entry with its
    /// published active ones (docs/crypto.md 3.4), then marks them synced.
    pub(crate) async fn publish_directory(&self, account: &Account) -> anyhow::Result<()> {
        let Some(directory) = &self.directory else {
            return Ok(());
        };
        let now = unix_now();
        for _ in 0..3 {
            let state = self.store.crypto_state(account.id, KIND_CRYPTO_KEY).await?;
            let mut keys = self.keys(account).await?;
            // Defaults first, then the newest: a directory may keep only a few.
            keys.sort_by_key(|k| (!k.is_default, std::cmp::Reverse(k.info.created_at)));
            let login = rp_core::normalize_address(&account.login);
            let mut published = Vec::new();
            for key in keys
                .iter()
                .filter(|k| k.publish && k.info.status(now) == KeyStatus::Active)
            {
                match key.kind {
                    KeyKind::OpenPgp => {
                        let address = if key.addresses.contains(&login) {
                            login.clone()
                        } else {
                            match key.addresses.first() {
                                Some(first) => first.clone(),
                                None => continue,
                            }
                        };
                        if let Ok(cut) = openpgp::for_address(&key.public, &address) {
                            published.push(DirectoryKey {
                                media_type: directory::MEDIA_PGP_KEYS.into(),
                                data: cut,
                            });
                        }
                    }
                    KeyKind::Smime => published.push(DirectoryKey {
                        media_type: directory::MEDIA_PKIX_CERT.into(),
                        data: key.public.clone(),
                    }),
                }
            }
            directory.publish(account, published).await?;
            self.store.mark_directory_synced(account.id, state).await?;
            // A change committed meanwhile publishes again itself, but its
            // answer may have reached the directory before ours.
            if self.store.crypto_state(account.id, KIND_CRYPTO_KEY).await? == state {
                break;
            }
        }
        Ok(())
    }

    // --- peer keys -------------------------------------------------------

    pub async fn peer_keys(&self, actor: &Account, address: Option<&str>) -> Result<Vec<PeerKey>> {
        let now = unix_now();
        let records = self.store.peer_keys(actor.id, address).await?;
        Ok(records.into_iter().map(|r| peer_key(r, now)).collect())
    }

    pub async fn peer_key(&self, actor: &Account, id: PeerKeyId) -> Result<PeerKey> {
        let record = self
            .store
            .peer_key(actor.id, id)
            .await?
            .ok_or(CryptoError::NotFound)?;
        Ok(peer_key(record, unix_now()))
    }

    /// Adds a peer key, or refreshes the one with this fingerprint for the
    /// address. The key must bind the address.
    #[allow(clippy::too_many_arguments)]
    pub async fn add_peer_key(
        &self,
        actor: &Account,
        kind: KeyKind,
        address: &str,
        public: Vec<u8>,
        chain: Vec<Vec<u8>>,
        source: PeerSource,
        verified: bool,
    ) -> Result<PeerKey> {
        let now = unix_now();
        let size = public.len() + chain.iter().map(Vec::len).sum::<usize>();
        if size > MAX_PEER_KEY_SIZE {
            return refused(Refusal::TooLarge);
        }
        let address = rp_core::normalize_address(address);
        let inspected = inspect(kind, &public, now)?;
        if !inspected.info.binds(&address) {
            return refused(Refusal::NoUserIdForEmail);
        }
        let chain = match kind {
            KeyKind::Smime => Self::check_chain(&chain)?,
            KeyKind::OpenPgp => Vec::new(),
        };
        let record = self
            .store
            .upsert_peer_key(
                actor.id,
                rec::NewPeerKeyRecord {
                    kind: kind.as_str().to_owned(),
                    address,
                    fingerprint: inspected.fingerprint,
                    public_data: inspected.public,
                    chain_data: join_chain(&chain),
                    source: source.as_str().to_owned(),
                    verified,
                    expires_at: inspected.info.expires_at,
                    revoked_at: inspected.info.revoked_at,
                    max_peer_keys: MAX_PEER_KEYS as i64,
                    now,
                },
            )
            .await?;
        self.mail.publish(actor.id);
        Ok(peer_key(record, now))
    }

    pub async fn set_peer_verified(
        &self,
        actor: &Account,
        id: PeerKeyId,
        verified: bool,
    ) -> Result<PeerKey> {
        let now = unix_now();
        let record = self
            .store
            .set_peer_verified(actor.id, id, verified, now)
            .await?;
        self.mail.publish(actor.id);
        Ok(peer_key(record, now))
    }

    pub async fn remove_peer_key(&self, actor: &Account, id: PeerKeyId) -> Result<()> {
        self.store.remove_peer_key(actor.id, id).await?;
        self.mail.publish(actor.id);
        Ok(())
    }

    // --- publication -------------------------------------------------------

    /// The WKD answer for one hash of one local domain (docs/crypto.md
    /// 4.2): the default active key, other active published keys newest
    /// first, then keys revoked in the last year. `None`: 404.
    pub async fn wkd(&self, domain: &str, hash: &str) -> Result<Option<Vec<u8>>> {
        if !wkd::is_hash(hash) {
            return Ok(None);
        }
        let now = unix_now();
        let mut rows = self
            .store
            .wkd_records(domain, hash, now - WKD_REVOKED_FOR)
            .await?;
        let active =
            |r: &rec::WkdRecord| r.revoked_at.is_none() && r.expires_at.is_none_or(|at| at > now);
        rows.retain(|r| active(r) || r.revoked_at.is_some());
        // Order: active default, other active newest first, revoked.
        rows.sort_by_key(|r| {
            (
                !active(r),
                !(r.is_default && active(r)),
                std::cmp::Reverse(r.key_created_at),
                r.key_id,
            )
        });
        rows.dedup_by_key(|r| r.key_id);
        if rows.is_empty() {
            return Ok(None);
        }
        Ok(Some(rows.into_iter().flat_map(|r| r.wkd_data).collect()))
    }

    /// The domain is local and has WKD on.
    pub async fn wkd_enabled(&self, domain: &str) -> Result<bool> {
        Ok(self.store.domain_wkd(domain).await? == Some(true))
    }

    // --- settings and policy -----------------------------------------------

    pub async fn settings(&self, actor: &Account) -> Result<Settings> {
        Ok(settings_from(self.store.crypto_settings(actor.id).await?))
    }

    pub async fn set_settings(&self, actor: &Account, change: SettingsChange) -> Result<Settings> {
        let mut record = self.store.crypto_settings(actor.id).await?;
        if let Some(minutes) = change.unlock_minutes {
            if !matches!(minutes, 0 | 5 | 15 | 60) {
                return refused(Refusal::InvalidValue("unlockMinutes"));
            }
            record.unlock_minutes = i64::from(minutes);
        }
        if change.lookup_keyserver == Some(true) && !self.policy().await?.allow_keyserver {
            return refused(Refusal::KeyserverDisabled);
        }
        if let Some(kind) = change.default_kind {
            record.default_kind = kind.as_str().to_owned();
        }
        let set = |field: &mut bool, value: Option<bool>| {
            if let Some(value) = value {
                *field = value;
            }
        };
        set(&mut record.sign_by_default, change.sign_by_default);
        set(&mut record.encrypt_by_default, change.encrypt_by_default);
        set(&mut record.autocrypt_send, change.autocrypt_send);
        set(&mut record.autocrypt_collect, change.autocrypt_collect);
        set(&mut record.lookup_wkd, change.lookup_wkd);
        set(&mut record.lookup_keyserver, change.lookup_keyserver);
        set(&mut record.smime_hide_subject, change.smime_hide_subject);
        let saved = self
            .store
            .set_crypto_settings(actor.id, record, unix_now())
            .await?;
        self.mail.publish(actor.id);
        Ok(settings_from(saved))
    }

    /// The server-wide policy, at most 30 seconds old on this node.
    pub async fn policy(&self) -> Result<Policy> {
        if let Ok(cached) = self.policy.lock()
            && let Some((policy, at)) = cached.as_ref()
            && at.elapsed() < POLICY_TTL
        {
            return Ok(policy.clone());
        }
        let policy = policy_from(self.store.crypto_policy().await?);
        if let Ok(mut cached) = self.policy.lock() {
            *cached = Some((policy.clone(), Instant::now()));
        }
        Ok(policy)
    }

    fn forget_policy(&self) {
        if let Ok(mut cached) = self.policy.lock() {
            *cached = None;
        }
    }

    /// Admin API.
    pub async fn set_policy(&self, change: PolicyChange) -> Result<Policy> {
        let record = self
            .store
            .update_crypto_policy(rec::CryptoPolicyUpdate {
                allow_escrow: change.allow_escrow,
                allow_external_lookup: change.allow_external_lookup,
                allow_keyserver: change.allow_keyserver,
                now: unix_now(),
            })
            .await?;
        self.forget_policy();
        Ok(policy_from(record))
    }

    /// Admin API. `NotFound` for a domain that is not local.
    pub async fn set_domain_wkd(&self, domain: &str, on: bool) -> Result<()> {
        Ok(self.store.set_domain_wkd(domain, on).await?)
    }

    /// `None` when the domain is not local.
    pub async fn domain_wkd(&self, domain: &str) -> Result<Option<bool>> {
        Ok(self.store.domain_wkd(domain).await?)
    }

    // --- S/MIME trust anchors (admin) ---------------------------------------

    pub async fn trust_roots(&self) -> Result<Vec<TrustRoot>> {
        Ok(self
            .store
            .trust_roots()
            .await?
            .into_iter()
            .map(trust_root)
            .collect())
    }

    /// DER or PEM. `Invalid(NotCa)` without basicConstraints cA,
    /// `RootExpired`, `RootTaken`.
    pub async fn add_trust_root(&self, der: Vec<u8>, note: String) -> Result<TrustRoot> {
        let der = x509::to_der(&der).map_err(key_error)?;
        let (subject, not_after, ca) = x509::ca_facts(&der).map_err(key_error)?;
        if !ca {
            return Err(CryptoError::Invalid(KeyError::NotCa));
        }
        let now = unix_now();
        if not_after <= now {
            return refused(Refusal::RootExpired);
        }
        let record = rec::TrustRootRecord {
            id: uuid::Uuid::now_v7().simple().to_string(),
            fingerprint: x509::fingerprint(&der),
            subject,
            der,
            not_after,
            note,
            created_at: now,
        };
        match self.store.add_trust_root(record.clone()).await {
            Err(CryptoStoreError::Store(StoreError::Conflict(_))) => refused(Refusal::RootTaken),
            Err(error) => Err(error.into()),
            Ok(()) => {
                self.forget_policy();
                Ok(trust_root(record))
            }
        }
    }

    pub async fn remove_trust_root(&self, id: &str) -> Result<()> {
        self.store.remove_trust_root(id).await?;
        self.forget_policy();
        Ok(())
    }

    // --- administration ----------------------------------------------------

    pub async fn stats(&self, domains: Option<&[String]>) -> Result<Vec<DomainStats>> {
        let records = self
            .store
            .crypto_stats(domains.map(<[String]>::to_vec))
            .await?;
        Ok(records
            .into_iter()
            .map(|r| DomainStats {
                domain: r.domain,
                wkd: r.wkd,
                users_with_keys: r.users_with_keys,
                openpgp_keys: r.openpgp_keys,
                smime_certificates: r.smime_certificates,
                published_openpgp: r.published_openpgp,
                escrowed_keys: r.escrowed_keys,
            })
            .collect())
    }

    pub async fn key_counts(&self, accounts: &[AccountId]) -> Result<Vec<(AccountId, KeyCounts)>> {
        let counts = self.store.crypto_key_counts(accounts.to_vec()).await?;
        Ok(counts
            .into_iter()
            .map(|(id, c)| {
                (
                    id,
                    KeyCounts {
                        openpgp: c.openpgp,
                        smime: c.smime,
                        escrowed: c.escrowed > 0,
                    },
                )
            })
            .collect())
    }

    /// How many own keys have an escrow, server-wide.
    pub async fn escrow_count(&self) -> Result<u64> {
        Ok(self.store.escrow_count().await?)
    }

    /// Deletes every escrow; answers how many (admin, after confirmation).
    pub async fn purge_escrow(&self) -> Result<u64> {
        Ok(self.store.purge_escrow(unix_now()).await?)
    }

    /// The account with this id, as crypto finds it.
    pub(crate) async fn account(&self, id: AccountId) -> Result<Option<Account>> {
        let addresses = self.store.crypto_account_addresses(id).await?;
        let Some(login) = addresses.first() else {
            return Ok(None);
        };
        Ok(self
            .store
            .crypto_account_by_address(login)
            .await?
            .filter(|a| a.id == id))
    }
}

#[cfg(test)]
mod tests;
