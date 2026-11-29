//! The value types of the crypto domain (docs/crypto.md 3.1). These are the
//! contract with `rp-jmap` (package B).

use rp_core::Seq;
use rp_store::crypto as rec;
use thiserror::Error;

pub type KeyId = i64;
pub type PeerKeyId = i64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyKind {
    OpenPgp,
    Smime,
}

impl KeyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenPgp => rec::KEY_KIND_OPENPGP,
            Self::Smime => rec::KEY_KIND_SMIME,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            rec::KEY_KIND_OPENPGP => Some(Self::OpenPgp),
            rec::KEY_KIND_SMIME => Some(Self::Smime),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretFormat {
    /// A binary transferable secret key, every secret packet protected.
    OpenPgpTsk,
    Pkcs12,
}

impl SecretFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenPgpTsk => rec::SECRET_OPENPGP_TSK,
            Self::Pkcs12 => rec::SECRET_PKCS12,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            rec::SECRET_OPENPGP_TSK => Some(Self::OpenPgpTsk),
            rec::SECRET_PKCS12 => Some(Self::Pkcs12),
            _ => None,
        }
    }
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

impl KeyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

/// What rp-crypto read from a key. Never taken from the client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    /// `ed25519+cv25519`, `rsa3072`, `ecdsa-p256` …
    pub algorithm: String,
    /// OpenPGP: the verified user IDs. S/MIME: the subject, then the SAN
    /// addresses.
    pub user_ids: Vec<String>,
    /// The lowercase addresses those bind.
    pub emails: Vec<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub can_encrypt: bool,
    pub can_sign: bool,
    /// OpenPGP 4 or 6; S/MIME 3 (X.509 v3).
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

    pub fn binds(&self, address: &str) -> bool {
        let address = rp_core::normalize_address(address);
        self.emails.contains(&address)
    }
}

/// Why a key or certificate was not accepted. `code()` is the stable
/// `crypto.*` description the JMAP layer reports.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum KeyError {
    #[error("not a key: {0}")]
    Malformed(String),
    #[error("a public key must not contain secret key packets")]
    SecretPacketInPublic,
    #[error("more than one primary key")]
    SeveralPrimaryKeys,
    #[error("no user ID with a valid self-signature")]
    NoVerifiedUserId,
    #[error("the primary key's self-signature does not verify")]
    BadSelfSignature,
    #[error("RSA keys need at least 2048 bits")]
    WeakKey,
    #[error("unsupported key version {0}")]
    UnsupportedVersion(u8),
    #[error("more than {0} user IDs")]
    TooManyUserIds(usize),
    #[error("a secret key packet is not protected by a passphrase")]
    UnprotectedSecret,
    #[error("no secret key packets")]
    NotSecret,
    #[error("no user ID for this address")]
    NoUserIdForAddress,
    #[error("the certificate is not for email protection")]
    NotEmailCert,
    #[error("not a CA certificate")]
    NotCa,
}

impl KeyError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::SecretPacketInPublic => "crypto.secretInPublic",
            Self::UnprotectedSecret => "crypto.unprotectedSecret",
            Self::NoUserIdForAddress => "crypto.noUserIdForEmail",
            Self::NotEmailCert => "crypto.notEmailCert",
            _ => "crypto.invalidKey",
        }
    }
}

/// One own key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnKey {
    pub id: KeyId,
    pub kind: KeyKind,
    pub fingerprint: String,
    /// OpenPGP: binary transferable public key. S/MIME: certificate DER.
    pub public: Vec<u8>,
    /// S/MIME intermediates, each DER.
    pub chain: Vec<Vec<u8>>,
    pub has_secret: bool,
    pub info: KeyInfo,
    /// The account's addresses the key binds, lowercase.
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
    /// OpenPGP: armored or binary. S/MIME: DER or PEM.
    pub public: Vec<u8>,
    pub chain: Vec<Vec<u8>>,
    pub secret: Option<SecretBundle>,
    pub publish: bool,
    pub is_default: bool,
    pub label: String,
}

/// `None` leaves a field alone.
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

impl PeerSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Import => rec::PEER_SOURCE_IMPORT,
            Self::Autocrypt => rec::PEER_SOURCE_AUTOCRYPT,
            Self::Smime => rec::PEER_SOURCE_SMIME,
            Self::Lookup => rec::PEER_SOURCE_LOOKUP,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            rec::PEER_SOURCE_IMPORT => Some(Self::Import),
            rec::PEER_SOURCE_AUTOCRYPT => Some(Self::Autocrypt),
            rec::PEER_SOURCE_SMIME => Some(Self::Smime),
            rec::PEER_SOURCE_LOOKUP => Some(Self::Lookup),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PreferEncrypt {
    Mutual,
    NoPreference,
}

impl PreferEncrypt {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mutual => "mutual",
            Self::NoPreference => "nopreference",
        }
    }

    pub fn parse(value: &str) -> Self {
        if value.eq_ignore_ascii_case("mutual") {
            Self::Mutual
        } else {
            Self::NoPreference
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

impl LookupSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Peer => "peer",
            Self::Contact => "contact",
            Self::Directory => "directory",
            Self::Wkd => "wkd",
            Self::Vks => "vks",
        }
    }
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
    /// When a remote source fetched it.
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
    /// The SSRF rules refused the URL (PKI relay).
    Forbidden,
}

impl RemoteStatus {
    /// The JMAP spelling (docs/crypto.md 5.7 and 5.8; PKI says `ok` for
    /// [`Self::Found`]).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Found => "found",
            Self::NotFound => "notFound",
            Self::Error => "error",
            Self::RateLimited => "rateLimited",
            Self::TooLarge => "tooLarge",
            Self::Skipped => "skipped",
            Self::Disabled => "disabled",
            Self::Cached => "cached",
            Self::Forbidden => "forbidden",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactsStatus {
    Used,
    Unavailable,
}

impl ContactsStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Used => "used",
            Self::Unavailable => "unavailable",
        }
    }
}

/// The answer for one address (or, by fingerprint, one fingerprint).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    /// The address asked for, lowercase; for a fingerprint lookup the
    /// fingerprint, uppercase.
    pub address: String,
    pub by_fingerprint: bool,
    /// In the order of docs/crypto.md 4.3.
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

impl PkiKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ocsp => "ocsp",
            Self::Crl => "crl",
            Self::CaIssuers => "caIssuers",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ocsp" => Some(Self::Ocsp),
            "crl" => Some(Self::Crl),
            "caIssuers" => Some(Self::CaIssuers),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkiRequest {
    pub kind: PkiKind,
    pub url: String,
    /// OCSP only: the DER request.
    pub body: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkiResponse {
    /// `Found` (JMAP `ok`), `Error`, `TooLarge`, `Forbidden` or
    /// `RateLimited`.
    pub status: RemoteStatus,
    pub content_type: Option<String>,
    pub data: Option<Vec<u8>>,
}

/// Per-user settings (docs/crypto.md 5.8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub default_kind: KeyKind,
    pub sign_by_default: bool,
    pub encrypt_by_default: bool,
    pub autocrypt_send: bool,
    pub autocrypt_collect: bool,
    pub lookup_wkd: bool,
    /// As stored; ignored while the policy forbids the key server.
    pub lookup_keyserver: bool,
    /// 5, 15, 60 or 0 (until the session ends).
    pub unlock_minutes: u32,
    pub smime_hide_subject: bool,
    pub modseq: Seq,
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
    pub unlock_minutes: Option<u32>,
    pub smime_hide_subject: Option<bool>,
}

/// The server-wide switches (docs/crypto.md 6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub allow_escrow: bool,
    pub allow_external_lookup: bool,
    pub allow_keyserver: bool,
    /// Grows with every change to the policy or the trust roots: the
    /// `CryptoTrust/get` state.
    pub revision: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyChange {
    pub allow_escrow: Option<bool>,
    pub allow_external_lookup: Option<bool>,
    pub allow_keyserver: Option<bool>,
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DomainStats {
    pub domain: String,
    pub wkd: bool,
    pub users_with_keys: u64,
    pub openpgp_keys: u64,
    pub smime_certificates: u64,
    pub published_openpgp: u64,
    pub escrowed_keys: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyCounts {
    pub openpgp: u64,
    pub smime: u64,
    /// At least one key has an escrow.
    pub escrowed: bool,
}
