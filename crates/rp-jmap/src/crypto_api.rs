//! What the crypto methods need from the crypto domain (docs/crypto.md
//! section 3), as a trait: `rp_crypto::Crypto` implements it in production,
//! and an in-memory double does in tests.
//!
//! The types are `rp-crypto`'s. `CryptoError` and `Refusal` are those of
//! section 3.1, mirrored here until `rp-crypto` has its `Crypto`.

use async_trait::async_trait;
use rp_mail::Account;

pub use rp_crypto::{
    AutocryptState, Candidate, ContactsStatus, KeyChange, KeyError, KeyId, KeyInfo, KeyKind,
    KeyStatus, Lookup, LookupSource, NewKey, OwnKey, PeerKey, PeerKeyId, PeerSource, PkiKind,
    PkiRequest, PkiResponse, Policy, PreferEncrypt, RemoteStatus, SecretBundle, SecretFormat,
    Settings, SettingsChange, TrustRoot,
};

/// Why a key was refused (docs/crypto.md section 3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    TooManyKeys,
    TooLarge,
    NoOwnAddress,
    SecretPacketInPublic,
    UnprotectedSecret,
    FingerprintMismatch,
    AlreadyExists { existing: KeyId },
    EscrowDisabled,
    CannotEncrypt,
    NotEmailCert,
    TooManyPeerKeys,
    KeyserverDisabled,
    LookupDisabled,
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("not found")]
    NotFound,
    #[error("forbidden")]
    Forbidden,
    #[error("refused: {0:?}")]
    Refused(Refusal),
    /// The key does not parse or breaks a rule of section 3.2.
    #[error("invalid key: {0}")]
    Invalid(KeyError),
    #[error("crypto store: {0}")]
    Store(String),
    #[error(transparent)]
    Mail(#[from] rp_mail::MailError),
}

pub type Result<T> = std::result::Result<T, CryptoError>;

/// The operations of `rp_crypto::Crypto` that the webmail API calls.
#[async_trait]
pub trait CryptoApi: Send + Sync + 'static {
    async fn keys(&self, actor: &Account) -> Result<Vec<OwnKey>>;
    async fn add_key(&self, actor: &Account, new: NewKey) -> Result<OwnKey>;
    async fn update_key(&self, actor: &Account, id: KeyId, change: KeyChange) -> Result<OwnKey>;
    async fn remove_key(&self, actor: &Account, id: KeyId) -> Result<()>;
    async fn secret(&self, actor: &Account, id: KeyId) -> Result<Option<SecretBundle>>;

    async fn peer_keys(&self, actor: &Account, address: Option<&str>) -> Result<Vec<PeerKey>>;
    #[allow(clippy::too_many_arguments)]
    async fn add_peer_key(
        &self,
        actor: &Account,
        kind: KeyKind,
        address: &str,
        public: Vec<u8>,
        chain: Vec<Vec<u8>>,
        source: PeerSource,
        verified: bool,
    ) -> Result<PeerKey>;
    async fn set_peer_verified(
        &self,
        actor: &Account,
        id: PeerKeyId,
        verified: bool,
    ) -> Result<PeerKey>;
    async fn remove_peer_key(&self, actor: &Account, id: PeerKeyId) -> Result<()>;

    async fn lookup(
        &self,
        actor: &Account,
        addresses: &[String],
        kinds: &[KeyKind],
        remote: bool,
    ) -> Result<Vec<Lookup>>;
    async fn lookup_fingerprints(
        &self,
        actor: &Account,
        fingerprints: &[String],
    ) -> Result<Vec<Lookup>>;

    async fn wkd_enabled(&self, domain: &str) -> Result<bool>;
    async fn settings(&self, actor: &Account) -> Result<Settings>;
    async fn set_settings(&self, actor: &Account, change: SettingsChange) -> Result<Settings>;
    async fn policy(&self) -> Result<Policy>;
    async fn trust_roots(&self) -> Result<Vec<TrustRoot>>;
    async fn pki_fetch(
        &self,
        actor: &Account,
        requests: Vec<PkiRequest>,
    ) -> Result<Vec<PkiResponse>>;
}
