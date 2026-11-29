//! What the crypto methods need from the crypto domain (docs/crypto.md
//! section 3), as a trait: `rp_crypto::Crypto` implements it in production,
//! and an in-memory double does in tests.
//!
//! The types are those of section 3. Until package A's `rp-crypto` lands
//! they are mirrored here, field for field; then they become re-exports.

use async_trait::async_trait;
use rp_core::Seq;
use rp_mail::Account;

pub type KeyId = i64;
pub type PeerKeyId = i64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyKind {
    OpenPgp,
    Smime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretFormat {
    OpenPgpTsk,
    Pkcs12,
}

/// The passphrase-protected secret part, exactly as the browser made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretBundle {
    pub format: SecretFormat,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStatus {
    Active,
    Expired,
    Revoked,
}

/// What rp-crypto read from a key. Never taken from the client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub algorithm: String,
    pub user_ids: Vec<String>,
    pub emails: Vec<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub can_encrypt: bool,
    pub can_sign: bool,
    pub version: u8,
}

impl KeyInfo {
    pub fn status(&self, now: i64) -> KeyStatus {
        if self.revoked_at.is_some_and(|at| at <= now) {
            KeyStatus::Revoked
        } else if self.expires_at.is_some_and(|at| at <= now) {
            KeyStatus::Expired
        } else {
            KeyStatus::Active
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnKey {
    pub id: KeyId,
    pub kind: KeyKind,
    pub fingerprint: String,
    pub public: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    pub has_secret: bool,
    pub info: KeyInfo,
    pub addresses: Vec<String>,
    pub is_default: bool,
    pub publish: bool,
    pub label: String,
    pub added_at: i64,
    pub updated_at: i64,
    pub modseq: Seq,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewKey {
    pub kind: KeyKind,
    pub public: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    pub secret: Option<SecretBundle>,
    pub publish: bool,
    pub is_default: bool,
    pub label: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeyChange {
    /// A newer copy of the same key (new expiry, revocation, user IDs).
    pub public: Option<Vec<u8>>,
    /// `Some(None)` removes the escrow.
    pub secret: Option<Option<SecretBundle>>,
    pub publish: Option<bool>,
    pub is_default: Option<bool>,
    pub label: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerSource {
    Import,
    Autocrypt,
    Smime,
    Lookup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreferEncrypt {
    Mutual,
    NoPreference,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutocryptState {
    pub last_seen: i64,
    pub autocrypt_timestamp: i64,
    pub prefer_encrypt: PreferEncrypt,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerKey {
    pub id: PeerKeyId,
    pub kind: KeyKind,
    pub address: String,
    pub fingerprint: String,
    pub public: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    pub source: PeerSource,
    pub verified: bool,
    pub info: KeyInfo,
    pub autocrypt: Option<AutocryptState>,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub modseq: Seq,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupSource {
    Local,
    Peer,
    Contact,
    Directory,
    Wkd,
    Vks,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub kind: KeyKind,
    pub source: LookupSource,
    pub fingerprint: String,
    pub public: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    pub info: KeyInfo,
    pub peer_key: Option<PeerKeyId>,
    pub verified: bool,
    pub fetched_at: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteStatus {
    Found,
    NotFound,
    Error,
    RateLimited,
    TooLarge,
    Skipped,
    Disabled,
    Cached,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactsStatus {
    Used,
    Unavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    pub address: String,
    pub candidates: Vec<Candidate>,
    pub wkd: RemoteStatus,
    pub vks: RemoteStatus,
    pub contacts: ContactsStatus,
    pub autocrypt: Option<AutocryptState>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PkiKind {
    Ocsp,
    Crl,
    CaIssuers,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkiRequest {
    pub kind: PkiKind,
    pub url: String,
    pub body: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkiResponse {
    pub status: RemoteStatus,
    pub content_type: Option<String>,
    pub data: Option<Vec<u8>>,
}

/// The user's settings (`crypto_settings`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub default_kind: KeyKind,
    pub sign_by_default: bool,
    pub encrypt_by_default: bool,
    pub autocrypt_send: bool,
    pub autocrypt_collect: bool,
    pub lookup_wkd: bool,
    pub lookup_keyserver: bool,
    pub unlock_minutes: i64,
    pub smime_hide_subject: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            default_kind: KeyKind::OpenPgp,
            sign_by_default: false,
            encrypt_by_default: false,
            autocrypt_send: true,
            autocrypt_collect: true,
            lookup_wkd: true,
            lookup_keyserver: false,
            unlock_minutes: 15,
            smime_hide_subject: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsChange {
    pub default_kind: Option<KeyKind>,
    pub sign_by_default: Option<bool>,
    pub encrypt_by_default: Option<bool>,
    pub autocrypt_send: Option<bool>,
    pub autocrypt_collect: Option<bool>,
    pub lookup_wkd: Option<bool>,
    pub lookup_keyserver: Option<bool>,
    pub unlock_minutes: Option<i64>,
    pub smime_hide_subject: Option<bool>,
}

/// Server-wide policy (`crypto_policy`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub allow_escrow: bool,
    pub allow_external_lookup: bool,
    pub allow_keyserver: bool,
    pub revision: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustRoot {
    pub id: String,
    pub fingerprint: String,
    pub subject: String,
    pub der: Vec<u8>,
    pub not_after: i64,
    pub note: String,
    pub created_at: i64,
}

/// Why a key was refused (docs/crypto.md section 3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    TooManyKeys,
    TooLarge,
    NoOwnAddress,
    SecretPacketInPublic,
    UnprotectedSecret,
    FingerprintMismatch,
    AlreadyExists {
        existing: KeyId,
    },
    EscrowDisabled,
    CannotEncrypt,
    NotEmailCert,
    TooManyPeerKeys,
    KeyserverDisabled,
    LookupDisabled,
    /// A peer key that binds no user ID with the address it is stored for.
    NoUserIdForEmail,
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
    Invalid(String),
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
