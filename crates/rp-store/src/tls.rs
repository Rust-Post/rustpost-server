//! The server's TLS certificate and its ACME state (docs/acme.md). A trait
//! of its own: `rp-acme`'s controller, the admin API and the certificate
//! loader call it.
//!
//! Times are Unix seconds. The rules every store keeps, under any
//! interleaving of these calls:
//!
//! 1. [`TlsStore::put_tls_settings`] and [`TlsStore::switch_tls_key`] bump
//!    the settings epoch by one, atomically with the change. Settings that
//!    are already stored are no change: no bump.
//! 2. A [`LeaseGuard`] write ([`TlsStore::install_acme_certificate`],
//!    [`TlsStore::save_acme_state`], [`TlsStore::put_challenge`]) commits
//!    only if, inside the same transaction, the settings epoch equals the
//!    guard's and the `acme` job lease is held by the guard's owner and
//!    expires after the guard's `now`. Otherwise it writes nothing and
//!    returns `false`.
//! 3. Generations only grow: every installed certificate gets a generation
//!    higher than any before it, and [`TlsStore::current_certificate`] is
//!    the one with the highest.
//! 4. At most one key is `Current` and at most one is `Next`.
//! 5. [`TlsStore::put_acme_account`] never replaces stored credentials: it
//!    returns the credentials stored for that directory, which are the
//!    caller's only if none were there.
//! 6. [`TlsStore::upload_certificate`] is all or nothing: the key, the
//!    source, the epoch and the certificate change together, or none does.
//! 7. An administrator's change commits only against the state it was
//!    decided on: [`TlsStore::switch_tls_key`] and
//!    [`TlsStore::drop_next_tls_key`] name the staged key, and
//!    [`TlsStore::upload_certificate`] the generation it replaces. Each
//!    compares inside its own transaction, under the lock its write takes,
//!    and changes nothing on a difference.
//! 8. Every rule an administrator's change depends on is decided inside
//!    the store transaction that writes, never on a value read before: a
//!    key is staged ([`TlsStore::add_tls_key`] with `Next`) or switched only
//!    while the source is `Acme`; [`EabUpdate::Keep`] keeps the binding
//!    stored at the moment of the write; whether settings changed at all
//!    is decided by the write; DNS sightings are ordered by time: an
//!    absence observed at `t` ([`TlsStore::forget_tls_key_seen`]) is kept
//!    as the key's latest absence and clears a sighting made at or before
//!    `t`, never a later one; a sighting
//!    ([`TlsStore::mark_tls_key_seen`]) made at or before the latest
//!    absence is refused, however late it arrives, and a competing one gets
//!    the persisted sighting; a switch commits only with the sighting its
//!    wait was decided on; a staged key is written together with the TLSA
//!    RRset TTL measured before it ([`TlsStore::stage_tls_key`]), so no
//!    staged key is ever visible without it; new account credentials are
//!    stored with the settings write that checked the epoch, or not at
//!    all; an upload checks its certificate is valid at a time read from
//!    the caller's clock once the write holds its locks; every writer that
//!    can make or change the settings row (saves, epoch bumps) is ordered
//!    with the others even while there is no row yet; a settings save with
//!    [`ExpectedEpoch::NoSettings`] or [`ExpectedEpoch::Epoch`] commits
//!    only if the settings are still those the caller read (compare and
//!    set).

use crate::Result;
use async_trait::async_trait;

/// The `job_lease` name of the ACME issuer.
pub const ACME_LEASE: &str = "acme";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CertSource {
    Acme,
    Uploaded,
    SelfSigned,
}

impl CertSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Acme => "acme",
            Self::Uploaded => "uploaded",
            Self::SelfSigned => "selfSigned",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "acme" => Some(Self::Acme),
            "uploaded" => Some(Self::Uploaded),
            "selfSigned" => Some(Self::SelfSigned),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChallengeKind {
    TlsAlpn01,
    Http01,
}

impl ChallengeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TlsAlpn01 => "tls-alpn-01",
            Self::Http01 => "http-01",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "tls-alpn-01" => Some(Self::TlsAlpn01),
            "http-01" => Some(Self::Http01),
            _ => None,
        }
    }
}

/// A certificate key's type. The server makes P-256 and RSA 2048 keys for
/// ACME ([`KeyType::ACME`]); an uploaded or imported certificate may bring
/// any of these (certbot makes P-384 and RSA 3072/4096 keys too).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyType {
    EcdsaP256,
    Rsa2048,
    EcdsaP384,
    Rsa3072,
    Rsa4096,
}

impl KeyType {
    /// The types the ACME settings may name.
    pub const ACME: [KeyType; 2] = [KeyType::EcdsaP256, KeyType::Rsa2048];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaP256 => "ecdsa-p256",
            Self::Rsa2048 => "rsa-2048",
            Self::EcdsaP384 => "ecdsa-p384",
            Self::Rsa3072 => "rsa-3072",
            Self::Rsa4096 => "rsa-4096",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ecdsa-p256" => Some(Self::EcdsaP256),
            "rsa-2048" => Some(Self::Rsa2048),
            "ecdsa-p384" => Some(Self::EcdsaP384),
            "rsa-3072" => Some(Self::Rsa3072),
            "rsa-4096" => Some(Self::Rsa4096),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyState {
    Current,
    Next,
    Retired,
}

/// External account binding (docs/acme.md 9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eab {
    pub key_id: String,
    /// The HMAC key, base64url as the authority hands it out.
    pub hmac_key: String,
}

/// The administrator's choice (docs/acme.md 8, `tls_settings`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsSettings {
    pub source: CertSource,
    pub epoch: i64,
    pub directory_url: Option<String>,
    /// A `mailto:` URL, or none.
    pub contact: Option<String>,
    pub eab: Option<Eab>,
    pub challenge: ChallengeKind,
    pub key_type: KeyType,
    /// The optional names the administrator ticked; the hostname is
    /// always added by the controller and is not stored here.
    pub names: Vec<String>,
    /// "Renew now": set by the console, cleared by the controller once an
    /// ACME certificate installed at or after this time answers it
    /// (docs/acme.md 5.1).
    pub renew_requested_at: Option<i64>,
    pub updated_at: i64,
}

/// The external account binding a settings write leaves (rule 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EabUpdate {
    /// The binding stored when the write commits, if it is for the same
    /// directory; none for another directory.
    Keep,
    Set(Eab),
    Clear,
}

/// What [`TlsStore::put_tls_settings`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsWritten {
    pub settings: TlsSettings,
    /// False when the settings were stored already: nothing was written
    /// and the epoch is the same (rule 1).
    pub changed: bool,
}

/// What a settings save expects to replace (rule 8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExpectedEpoch {
    /// Whatever is stored (the command line, setup).
    #[default]
    Any,
    /// No settings stored yet.
    NoSettings,
    /// The settings of this epoch.
    Epoch(i64),
}

/// What [`TlsStore::put_tls_settings`] writes; the epoch is the store's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsSettingsUpdate {
    pub source: CertSource,
    pub directory_url: Option<String>,
    pub contact: Option<String>,
    pub eab: EabUpdate,
    pub challenge: ChallengeKind,
    pub key_type: KeyType,
    pub names: Vec<String>,
    /// Compare and set: anything but `Any` fails with
    /// `Conflict("tls_settings")`, writing nothing, when the stored
    /// settings are not the expected ones.
    pub expected_epoch: ExpectedEpoch,
    /// Credentials of an account just created at `directory_url`, stored
    /// (first wins, rule 5) in the same transaction as the settings, after
    /// the compare and set: a refused save stores none (rule 8).
    pub account_credentials: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsKey {
    pub id: i64,
    pub key_type: KeyType,
    /// PKCS #8, DER.
    pub pkcs8: Vec<u8>,
    pub state: KeyState,
    pub created_at: i64,
    /// When a secure lookup first found this key's TLSA record
    /// (docs/acme.md 6, step 2).
    pub first_seen_in_dns: Option<i64>,
    /// The TTL of the hostname's TLSA RRset when the key was staged, before
    /// the administrator added its record: how long caches may still hold
    /// the RRset without it (docs/acme.md 6, step 2). `None`: no secure
    /// RRset then.
    pub rrset_ttl_at_staging: Option<i64>,
    /// When a secure lookup last found this key's TLSA record gone: a
    /// sighting made at or before it is refused (rule 8).
    pub last_absent_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCertificate {
    pub generation: i64,
    pub source: CertSource,
    pub key_id: i64,
    /// The chain, server certificate first.
    pub chain_pem: String,
    pub names: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
    pub installed_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCertificate {
    pub source: CertSource,
    pub key_id: i64,
    pub chain_pem: String,
    pub names: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
}

/// The key of an uploaded certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UploadKey {
    /// The current key, by id: the upload renews with the same key.
    Current(i64),
    /// A new key, PKCS #8 DER.
    New { key_type: KeyType, pkcs8: Vec<u8> },
}

/// What a guarded write is checked against (rule 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseGuard {
    pub epoch: i64,
    pub owner: String,
    pub now: i64,
}

/// A pending challenge answer (docs/acme.md 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredChallenge {
    pub name: String,
    pub kind: ChallengeKind,
    pub token: String,
    /// `token.thumbprint` (RFC 8555, section 8.1).
    pub key_authorization: String,
    pub epoch: i64,
    pub expires_at: i64,
}

#[async_trait]
pub trait TlsStore: Send + Sync {
    async fn tls_settings(&self) -> Result<Option<TlsSettings>>;
    /// Writes the settings, with a new epoch, unless they are stored
    /// already (rules 1 and 8).
    async fn put_tls_settings(
        &self,
        update: TlsSettingsUpdate,
        now: i64,
    ) -> Result<SettingsWritten>;
    /// Sets "Renew now". Does not change the epoch.
    async fn request_renewal(&self, now: i64) -> Result<()>;
    /// Clears "Renew now" if it is still the request made at `requested_at`.
    async fn clear_renewal_request(&self, requested_at: i64) -> Result<()>;

    /// Stored account credentials (instant-acme `AccountCredentials`,
    /// JSON) for a directory.
    async fn acme_account(&self, directory_url: &str) -> Result<Option<String>>;
    /// Rule 5.
    async fn put_acme_account(
        &self,
        directory_url: &str,
        credentials: &str,
        now: i64,
    ) -> Result<String>;

    async fn tls_keys(&self) -> Result<Vec<TlsKey>>;
    /// Adds the `Current` key; fails with `Conflict("tls_key")` if there is
    /// one (rule 4). A `Next` key is staged with
    /// [`TlsStore::stage_tls_key`] only: any other state is an error.
    async fn add_tls_key(
        &self,
        key_type: KeyType,
        pkcs8: &[u8],
        state: KeyState,
        now: i64,
    ) -> Result<TlsKey>;
    /// Makes the `Next` key `Current` and the old one `Retired`, bumps the
    /// epoch (rule 1) and sets "Renew now" to `now`, all in one
    /// transaction, if the `Next` key is `expected_next` (rule 7) with the
    /// first sighting `expected_seen` the caller's wait was decided on
    /// (rule 8). `NotFound` without a `Next` key, `Conflict("tls_key")`
    /// when it is another one, `Conflict("tls_key_seen")` when its sighting
    /// is another one, `Conflict("tls_source")` unless the source is
    /// `Acme` (rule 8).
    /// Stages the `Next` key with `rrset_ttl`, the TTL of the hostname's
    /// TLSA RRset looked up before the key was made (`None`: no secure
    /// RRset), in one write: the key is never visible without it (rule 8).
    /// `Conflict("tls_key")` if a key is staged (rule 4),
    /// `Conflict("tls_source")` unless the source is `Acme` when it commits
    /// (rule 8).
    async fn stage_tls_key(
        &self,
        key_type: KeyType,
        pkcs8: &[u8],
        rrset_ttl: Option<i64>,
        now: i64,
    ) -> Result<TlsKey>;
    async fn switch_tls_key(
        &self,
        expected_next: i64,
        expected_seen: Option<i64>,
        now: i64,
    ) -> Result<TlsSettings>;
    /// Deletes the `Next` key if it is `expected_next` (rule 7); retires it
    /// instead when a certificate names it. `NotFound` without a `Next`
    /// key, `Conflict("tls_key")` when it is another one.
    async fn drop_next_tls_key(&self, expected_next: i64) -> Result<()>;
    /// Records the first sighting of `key_id`'s TLSA record at `at`, unless
    /// one is stored or `at` is not after the key's latest absence; returns
    /// the sighting stored now (rule 8), `None` when there is none or the
    /// key is gone.
    async fn mark_tls_key_seen(&self, key_id: i64, at: i64) -> Result<Option<i64>>;
    /// The record of `key_id` was observed gone at `absent_at`: keeps the
    /// latest such time, and clears a sighting made at or before it, so a
    /// later sighting starts the wait again; a sighting made after it stays
    /// (docs/acme.md 6, rule 8).
    async fn forget_tls_key_seen(&self, key_id: i64, absent_at: i64) -> Result<()>;

    /// The certificate with the highest generation (rule 3).
    async fn current_certificate(&self) -> Result<Option<StoredCertificate>>;
    /// Only the highest generation: what nodes poll.
    async fn certificate_generation(&self) -> Result<Option<i64>>;
    /// Installs an ACME certificate under rule 2. `None` if the guard did
    /// not hold.
    async fn install_acme_certificate(
        &self,
        guard: &LeaseGuard,
        certificate: NewCertificate,
    ) -> Result<Option<i64>>;
    /// Installs an uploaded or self-signed certificate, unguarded. An
    /// upload also writes `source` in the settings and bumps the epoch, so
    /// a running order of the old source is dropped (docs/acme.md, rule 4).
    async fn install_certificate(&self, certificate: NewCertificate, now: i64) -> Result<i64>;
    /// Installs the self-signed placeholder (docs/acme.md 5.3) only if no
    /// certificate exists, checked under the lock that numbers
    /// generations, so a concurrent upload or install is never numbered
    /// below it. `None` when a certificate exists. The default is not
    /// atomic: stores override it.
    async fn install_placeholder(
        &self,
        certificate: NewCertificate,
        now: i64,
    ) -> Result<Option<i64>> {
        if self.current_certificate().await?.is_some() {
            return Ok(None);
        }
        self.install_certificate(certificate, now).await.map(Some)
    }
    /// Rule 6: makes `key` the current key (a staged one is dropped), the
    /// source `Uploaded` with a new epoch, and installs `certificate` with
    /// that key (its `key_id` is ignored). `Conflict("tls_key")` when
    /// `UploadKey::Current` names a key that is no longer current;
    /// `Conflict("tls_certificate")` when the highest generation is not
    /// `expected_generation` (`None`: no certificate yet), rule 7;
    /// `Conflict("tls_validity")` when `certificate` is not valid at the
    /// time `clock` gives once the write holds its locks (rule 8): a wait
    /// for another writer's locks counts. A staged key is dropped in every
    /// case that writes.
    async fn upload_certificate(
        &self,
        key: UploadKey,
        certificate: NewCertificate,
        expected_generation: Option<i64>,
        clock: &(dyn Fn() -> i64 + Send + Sync),
    ) -> Result<i64> {
        let _ = (key, certificate, expected_generation, clock);
        Err(crate::StoreError::Backend(
            "uploads are not supported".into(),
        ))
    }

    /// The controller's own state (`rp_acme::AcmeState`, JSON), opaque here.
    async fn acme_state(&self) -> Result<Option<String>>;
    /// Rule 2.
    async fn save_acme_state(&self, guard: &LeaseGuard, state: &str) -> Result<bool>;

    /// Rule 2.
    async fn put_challenge(&self, guard: &LeaseGuard, challenge: StoredChallenge) -> Result<bool>;
    /// Unguarded: withdrawing is always allowed.
    async fn remove_challenge(&self, name: &str, kind: ChallengeKind, token: &str) -> Result<()>;
    /// The controller's withdrawal: removes the answer only if, in the same
    /// transaction, the `acme` lease is held by the guard's owner and
    /// expires after the guard's `now` (the epoch is not checked: an
    /// answer of an older epoch is withdrawn too). A node that lost the
    /// lease cannot remove the answer the next holder published again for
    /// the same token. `false` when the lease did not hold.
    async fn withdraw_challenge(
        &self,
        guard: &LeaseGuard,
        name: &str,
        kind: ChallengeKind,
        token: &str,
    ) -> Result<bool> {
        let _ = (guard, name, kind, token);
        Err(crate::StoreError::Backend(
            "guarded withdrawals are not supported".into(),
        ))
    }
    /// The answers for a name, those of older epochs and expired ones left
    /// out (`now` against `expires_at`, the epoch against the settings').
    async fn challenges_for(
        &self,
        name: &str,
        kind: ChallengeKind,
        now: i64,
    ) -> Result<Vec<StoredChallenge>>;
    /// The HTTP-01 answer for a token, same filtering.
    async fn http_challenge(&self, token: &str, now: i64) -> Result<Option<StoredChallenge>>;
    /// Deletes expired answers and those of older epochs.
    async fn purge_challenges(&self, now: i64) -> Result<u64>;
}
