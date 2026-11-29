//! Crypto storage (docs/crypto.md, sections 2 and 3): own keys, peer keys,
//! Autocrypt state, settings, policy, trust roots, the remote caches and the
//! Autocrypt inbox. A trait of its own so crypto code never touches the mail
//! trait. Only `rp-crypto` may call it: inspection, binding and escrow rules
//! live there, and the store only enforces what must hold under concurrency
//! (one default per kind, the limits, fingerprint uniqueness), inside the
//! change's transaction.
//!
//! Every per-account change reserves from the account's `change_seq`, which
//! takes the account row lock, so writes to one account are serialised.
//! Binary columns are passed as they are stored; nothing here parses keys.

use crate::{Account, StoreError};
use async_trait::async_trait;
use rp_core::{AccountId, EmailId, OrgId, Seq};
use thiserror::Error;

/// `change_log` kinds (docs/crypto.md 2.3).
pub const KIND_CRYPTO_KEY: &str = "crypto_key";
pub const KIND_CRYPTO_PEER_KEY: &str = "crypto_peer_key";
/// Logged with object id 0.
pub const KIND_CRYPTO_SETTINGS: &str = "crypto_settings";

/// `crypto_key.kind` and `crypto_peer_key.kind`.
pub const KEY_KIND_OPENPGP: &str = "openpgp";
pub const KEY_KIND_SMIME: &str = "smime";

/// `crypto_key.secret_format`.
pub const SECRET_OPENPGP_TSK: &str = "openpgp-tsk";
pub const SECRET_PKCS12: &str = "pkcs12";

/// `crypto_peer_key.source`.
pub const PEER_SOURCE_IMPORT: &str = "import";
pub const PEER_SOURCE_AUTOCRYPT: &str = "autocrypt";
pub const PEER_SOURCE_SMIME: &str = "smime";
pub const PEER_SOURCE_LOOKUP: &str = "lookup";

/// `crypto_inbox.state`.
pub const INBOX_PENDING: &str = "pending";
pub const INBOX_DONE: &str = "done";
pub const INBOX_FAILED: &str = "failed";

/// Why the store refused a crypto change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoRefusal {
    /// The account has the most own keys allowed.
    TooManyKeys,
    /// The account already has an own key of this kind and fingerprint.
    AlreadyExists { existing: i64 },
    /// The account has the most peer keys allowed and none may be evicted
    /// (every one is imported or verified).
    TooManyPeerKeys,
}

#[derive(Debug, Error)]
pub enum CryptoStoreError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("refused: {0:?}")]
    Refused(CryptoRefusal),
}

pub type CryptoResult<T> = std::result::Result<T, CryptoStoreError>;

/// The passphrase-protected secret part of an own key, as the browser made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretRecord {
    /// [`SECRET_OPENPGP_TSK`] or [`SECRET_PKCS12`].
    pub format: String,
    pub data: Vec<u8>,
}

/// One address an own key binds, with what WKD serves for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyAddressRecord {
    /// Lowercase.
    pub address: String,
    /// Lowercase.
    pub domain: String,
    /// z-base-32 SHA-1 of the local part (docs/crypto.md 4.2).
    pub wkd_hash: String,
    /// OpenPGP only: the certificate cut to this address.
    pub wkd_data: Option<Vec<u8>>,
}

/// An own key, as stored. The escrow itself is only read through
/// [`CryptoStore::crypto_key_secret`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoKeyRecord {
    pub account_id: AccountId,
    pub id: i64,
    /// [`KEY_KIND_OPENPGP`] or [`KEY_KIND_SMIME`].
    pub kind: String,
    pub fingerprint: String,
    pub public_data: Vec<u8>,
    /// S/MIME intermediates, DER concatenated.
    pub chain_data: Option<Vec<u8>>,
    /// The format of the escrow, if there is one.
    pub secret_format: Option<String>,
    pub algorithm: String,
    pub user_ids: Vec<String>,
    pub key_created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub is_default: bool,
    pub publish: bool,
    pub label: String,
    pub directory_synced: bool,
    pub added_at: i64,
    pub updated_at: i64,
    pub modseq: Seq,
    /// The `crypto_key_address` rows, by address.
    pub addresses: Vec<KeyAddressRecord>,
}

impl CryptoKeyRecord {
    pub fn has_secret(&self) -> bool {
        self.secret_format.is_some()
    }
}

/// What `rp-crypto` read from a public key, stored next to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyRecord {
    pub public_data: Vec<u8>,
    pub chain_data: Option<Vec<u8>>,
    pub algorithm: String,
    pub user_ids: Vec<String>,
    pub key_created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    /// Replaces every `crypto_key_address` row of the key.
    pub addresses: Vec<KeyAddressRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCryptoKeyRecord {
    pub kind: String,
    pub fingerprint: String,
    pub public: PublicKeyRecord,
    pub secret: Option<SecretRecord>,
    /// Ignored for the account's first key of the kind, which is always the
    /// default.
    pub is_default: bool,
    pub publish: bool,
    pub label: String,
    /// At most this many own keys (both kinds) per account.
    pub max_keys: i64,
    pub now: i64,
}

/// `None` leaves a field alone. `secret: Some(None)` removes the escrow.
/// `is_default: Some(true)` clears the default of the other keys of the
/// kind; `Some(false)` on the default is ignored (a kind with keys always
/// has one default).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CryptoKeyUpdate {
    pub public: Option<PublicKeyRecord>,
    pub secret: Option<Option<SecretRecord>>,
    pub is_default: Option<bool>,
    pub publish: Option<bool>,
    pub label: Option<String>,
    pub now: i64,
}

/// One row of the WKD query (docs/crypto.md 4.2), before ordering.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WkdRecord {
    pub key_id: i64,
    pub wkd_data: Vec<u8>,
    pub is_default: bool,
    pub key_created_at: i64,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

/// The local account an address belongs to, with its published own keys
/// bound to that address (lookup step 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalKeys {
    pub account: Account,
    pub keys: Vec<CryptoKeyRecord>,
}

/// Autocrypt peer state (`crypto_autocrypt_peer`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AutocryptRecord {
    pub address: String,
    pub last_seen: i64,
    pub autocrypt_timestamp: i64,
    pub peer_key_id: i64,
    /// `mutual` or `nopreference`.
    pub prefer_encrypt: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerKeyRecord {
    pub account_id: AccountId,
    pub id: i64,
    pub kind: String,
    /// Lowercase.
    pub address: String,
    pub fingerprint: String,
    pub public_data: Vec<u8>,
    pub chain_data: Option<Vec<u8>>,
    /// One of the `PEER_SOURCE_*` values.
    pub source: String,
    pub verified: bool,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub modseq: Seq,
    /// The Autocrypt state whose key this is, if any.
    pub autocrypt: Option<AutocryptRecord>,
}

/// A peer key to add, or to refresh when the account already has this kind,
/// address and fingerprint. On a refresh the public data, expiry and
/// revocation are replaced, `last_seen_at` moves, `verified` stays true once
/// true, and the source only changes to `import` (a manual import wins over
/// what was collected).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewPeerKeyRecord {
    pub kind: String,
    /// Lowercase.
    pub address: String,
    pub fingerprint: String,
    pub public_data: Vec<u8>,
    pub chain_data: Option<Vec<u8>>,
    pub source: String,
    pub verified: bool,
    pub expires_at: Option<i64>,
    pub revoked_at: Option<i64>,
    /// At most this many peer keys per account. Over it, the least
    /// recently seen unverified `autocrypt` and `lookup` rows go first.
    pub max_peer_keys: i64,
    pub now: i64,
}

/// One application of the Autocrypt update (docs/crypto.md 4.6), in one
/// transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AutocryptWrite {
    /// A message without a usable header: moves `last_seen` of an existing
    /// peer forward. Nothing happens without a peer row.
    LastSeen { address: String, last_seen: i64 },
    /// A header that wins: stores its key as a peer key (source
    /// `autocrypt`) and replaces the peer state.
    Replace {
        last_seen: i64,
        autocrypt_timestamp: i64,
        prefer_encrypt: String,
        key: Box<NewPeerKeyRecord>,
    },
}

/// `crypto_settings`; [`Default`] is what an account without a row has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoSettingsRecord {
    /// [`KEY_KIND_OPENPGP`] or [`KEY_KIND_SMIME`].
    pub default_kind: String,
    pub sign_by_default: bool,
    pub encrypt_by_default: bool,
    pub autocrypt_send: bool,
    pub autocrypt_collect: bool,
    pub lookup_wkd: bool,
    pub lookup_keyserver: bool,
    /// 5, 15, 60 or 0.
    pub unlock_minutes: i64,
    pub smime_hide_subject: bool,
    pub updated_at: i64,
    /// 0 for an account that never saved settings.
    pub modseq: Seq,
}

impl Default for CryptoSettingsRecord {
    fn default() -> Self {
        Self {
            default_kind: KEY_KIND_OPENPGP.into(),
            sign_by_default: false,
            encrypt_by_default: false,
            autocrypt_send: true,
            autocrypt_collect: true,
            lookup_wkd: true,
            lookup_keyserver: false,
            unlock_minutes: 15,
            smime_hide_subject: false,
            updated_at: 0,
            modseq: 0,
        }
    }
}

/// `crypto_policy`, the server-wide switches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoPolicyRecord {
    pub allow_escrow: bool,
    pub allow_external_lookup: bool,
    pub allow_keyserver: bool,
    /// Grows with every change to the policy or the trust roots.
    pub revision: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CryptoPolicyUpdate {
    pub allow_escrow: Option<bool>,
    pub allow_external_lookup: Option<bool>,
    pub allow_keyserver: Option<bool>,
    pub now: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustRootRecord {
    /// UUID v7, 32 hex digits.
    pub id: String,
    /// SHA-256 of the DER, uppercase hex.
    pub fingerprint: String,
    pub subject: String,
    pub der: Vec<u8>,
    pub not_after: i64,
    pub note: String,
    pub created_at: i64,
}

/// A cached remote lookup (`crypto_lookup_cache`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LookupCacheRecord {
    /// `wkd` or `vks`.
    pub source: String,
    /// The address, lowercase, or for VKS by fingerprint the fingerprint.
    pub address: String,
    /// `found`, `not_found` or `error`.
    pub status: String,
    pub data: Option<Vec<u8>>,
    /// WKD: `advanced` or `direct`.
    pub method: Option<String>,
    pub fetched_at: i64,
    pub expires_at: i64,
}

/// A cached PKI fetch (`crypto_pki_cache`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PkiCacheRecord {
    pub key: String,
    /// `ocsp`, `crl` or `caIssuers`.
    pub kind: String,
    pub status: String,
    pub data: Option<Vec<u8>>,
    pub fetched_at: i64,
    pub expires_at: i64,
}

/// A leased `crypto_inbox` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoInboxRow {
    pub account_id: AccountId,
    pub email_id: EmailId,
    pub created_at: i64,
    /// Attempts that finished before this one.
    pub attempts: i64,
}

/// Counts for one domain (by the login domain of the accounts).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoDomainStatsRecord {
    pub domain: String,
    pub wkd: bool,
    pub users_with_keys: u64,
    pub openpgp_keys: u64,
    pub smime_certificates: u64,
    pub published_openpgp: u64,
    pub escrowed_keys: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CryptoKeyCountsRecord {
    pub openpgp: u64,
    pub smime: u64,
    pub escrowed: u64,
}

#[async_trait]
pub trait CryptoStore: Send + Sync + 'static {
    // --- accounts, as crypto sees them ----------------------------------
    /// Every address of the account, lowercase: the login first, then the
    /// others sorted. Empty for an unknown account.
    async fn crypto_account_addresses(&self, account: AccountId) -> CryptoResult<Vec<String>>;
    /// The account an address (lowercased here) belongs to.
    async fn crypto_account_by_address(&self, address: &str) -> CryptoResult<Option<Account>>;
    /// The last change sequence logged for `kind` (one of the `KIND_CRYPTO_*`
    /// values), or 0.
    async fn crypto_state(&self, account: AccountId, kind: &str) -> CryptoResult<Seq>;

    // --- own keys ---------------------------------------------------------
    /// The account's own keys, by id.
    async fn crypto_keys(&self, account: AccountId) -> CryptoResult<Vec<CryptoKeyRecord>>;
    async fn crypto_key(
        &self,
        account: AccountId,
        id: i64,
    ) -> CryptoResult<Option<CryptoKeyRecord>>;
    /// Stores a key with its addresses. `TooManyKeys`, `AlreadyExists`.
    /// Logs `crypto_key` `c` (and `u` for a key that lost the default).
    /// The account's keys are marked not synced to the directory.
    async fn add_crypto_key(
        &self,
        account: AccountId,
        new: NewCryptoKeyRecord,
    ) -> CryptoResult<CryptoKeyRecord>;
    /// `NotFound`. Logs `u` for the key and for one that lost the default.
    async fn update_crypto_key(
        &self,
        account: AccountId,
        id: i64,
        update: CryptoKeyUpdate,
    ) -> CryptoResult<CryptoKeyRecord>;
    /// `NotFound`. When the key was the default, the newest other key of the
    /// kind that is neither expired nor revoked at `now` becomes the default
    /// (none if there is no such key). Logs `d`, and `u` for the new default.
    async fn remove_crypto_key(&self, account: AccountId, id: i64, now: i64) -> CryptoResult<()>;
    async fn crypto_key_secret(
        &self,
        account: AccountId,
        id: i64,
    ) -> CryptoResult<Option<SecretRecord>>;

    // --- publication ------------------------------------------------------
    /// The rows WKD may serve for a domain and hash: published OpenPGP keys
    /// of the account that still owns the address, on a domain with WKD on,
    /// not revoked before `revoked_after`. Unordered.
    async fn wkd_records(
        &self,
        domain: &str,
        hash: &str,
        revoked_after: i64,
    ) -> CryptoResult<Vec<WkdRecord>>;
    /// `None` when the domain is not local.
    async fn domain_wkd(&self, domain: &str) -> CryptoResult<Option<bool>>;
    /// `NotFound` for a domain that is not local.
    async fn set_domain_wkd(&self, domain: &str, on: bool) -> CryptoResult<()>;
    /// The domains of the account's addresses that have WKD on, sorted.
    async fn account_wkd_domains(&self, account: AccountId) -> CryptoResult<Vec<String>>;
    /// The account owning `address`, with its published keys bound to that
    /// address (of any status). `None` when no account has the address.
    async fn local_keys(&self, address: &str) -> CryptoResult<Option<LocalKeys>>;
    /// Accounts with an own key not yet synced to the directory, at most
    /// `limit`.
    async fn unsynced_directory_accounts(&self, limit: i64) -> CryptoResult<Vec<AccountId>>;
    /// Marks the account's keys synced, except those changed after
    /// `up_to` (a later change publishes again).
    async fn mark_directory_synced(&self, account: AccountId, up_to: Seq) -> CryptoResult<()>;

    // --- peer keys --------------------------------------------------------
    /// The account's peer keys with their Autocrypt state, by id; only those
    /// for `address` (lowercased here) when given.
    async fn peer_keys(
        &self,
        account: AccountId,
        address: Option<&str>,
    ) -> CryptoResult<Vec<PeerKeyRecord>>;
    async fn peer_key(&self, account: AccountId, id: i64) -> CryptoResult<Option<PeerKeyRecord>>;
    /// Adds or refreshes (see [`NewPeerKeyRecord`]), evicting as needed.
    /// `TooManyPeerKeys`. Logs `crypto_peer_key` `c` or `u`, and `d` per
    /// evicted row.
    async fn upsert_peer_key(
        &self,
        account: AccountId,
        new: NewPeerKeyRecord,
    ) -> CryptoResult<PeerKeyRecord>;
    /// `NotFound`. Logs `u`.
    async fn set_peer_verified(
        &self,
        account: AccountId,
        id: i64,
        verified: bool,
        now: i64,
    ) -> CryptoResult<PeerKeyRecord>;
    /// `NotFound`. The Autocrypt state that pointed at the key goes too.
    /// Logs `d`.
    async fn remove_peer_key(&self, account: AccountId, id: i64) -> CryptoResult<()>;
    async fn autocrypt_peer(
        &self,
        account: AccountId,
        address: &str,
    ) -> CryptoResult<Option<AutocryptRecord>>;
    /// Applies an Autocrypt update. Logs `u` (or `c`) for the peer key whose
    /// state changed. `TooManyPeerKeys`.
    async fn write_autocrypt(&self, account: AccountId, write: AutocryptWrite) -> CryptoResult<()>;

    // --- settings and policy ----------------------------------------------
    /// The defaults when the account never saved any.
    async fn crypto_settings(&self, account: AccountId) -> CryptoResult<CryptoSettingsRecord>;
    /// Replaces the settings (`modseq` and `updated_at` in the argument are
    /// ignored). Logs `crypto_settings` `u`.
    async fn set_crypto_settings(
        &self,
        account: AccountId,
        settings: CryptoSettingsRecord,
        now: i64,
    ) -> CryptoResult<CryptoSettingsRecord>;
    async fn crypto_policy(&self) -> CryptoResult<CryptoPolicyRecord>;
    /// Moves the revision.
    async fn update_crypto_policy(
        &self,
        update: CryptoPolicyUpdate,
    ) -> CryptoResult<CryptoPolicyRecord>;
    /// How many own keys have an escrow, server-wide.
    async fn escrow_count(&self) -> CryptoResult<u64>;
    /// Deletes every escrow, logging `u` for each key, and says how many.
    async fn purge_escrow(&self, now: i64) -> CryptoResult<u64>;

    // --- S/MIME trust anchors ----------------------------------------------
    /// Oldest first.
    async fn trust_roots(&self) -> CryptoResult<Vec<TrustRootRecord>>;
    /// `Conflict` when the fingerprint is there. Moves the policy revision.
    async fn add_trust_root(&self, root: TrustRootRecord) -> CryptoResult<()>;
    /// `NotFound`. Moves the policy revision.
    async fn remove_trust_root(&self, id: &str) -> CryptoResult<()>;

    // --- caches -----------------------------------------------------------
    /// The entry, unless it expired at `now`.
    async fn lookup_cache(
        &self,
        org: OrgId,
        source: &str,
        address: &str,
        now: i64,
    ) -> CryptoResult<Option<LookupCacheRecord>>;
    /// Upsert: the later write wins.
    async fn put_lookup_cache(&self, org: OrgId, record: LookupCacheRecord) -> CryptoResult<()>;
    async fn pki_cache(&self, key: &str, now: i64) -> CryptoResult<Option<PkiCacheRecord>>;
    async fn put_pki_cache(&self, record: PkiCacheRecord) -> CryptoResult<()>;

    // --- the Autocrypt inbox ------------------------------------------------
    /// Leases up to `limit` pending rows, oldest first, to `lease_owner`
    /// until `lease_until`. A row is due when its lease (or retry delay) is
    /// over. Two concurrent callers never get the same row.
    async fn claim_crypto_inbox(
        &self,
        lease_owner: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> CryptoResult<Vec<CryptoInboxRow>>;
    /// Ends a leased row with [`INBOX_DONE`] or [`INBOX_FAILED`]. False if
    /// the lease was lost.
    async fn finish_crypto_inbox(
        &self,
        lease_owner: &str,
        account: AccountId,
        email: EmailId,
        state: &str,
    ) -> CryptoResult<bool>;
    /// Gives a leased row back, due again at `next_attempt_at`, counting the
    /// attempt. False if the lease was lost.
    async fn retry_crypto_inbox(
        &self,
        lease_owner: &str,
        account: AccountId,
        email: EmailId,
        next_attempt_at: i64,
    ) -> CryptoResult<bool>;
    /// The state of an email's row, if it has one.
    async fn crypto_inbox_state(
        &self,
        account: AccountId,
        email: EmailId,
    ) -> CryptoResult<Option<String>>;

    // --- administration -----------------------------------------------------
    /// Per domain, sorted by name; only `domains` when given.
    async fn crypto_stats(
        &self,
        domains: Option<Vec<String>>,
    ) -> CryptoResult<Vec<CryptoDomainStatsRecord>>;
    /// For each account given (accounts without keys get zeros).
    async fn crypto_key_counts(
        &self,
        accounts: Vec<AccountId>,
    ) -> CryptoResult<Vec<(AccountId, CryptoKeyCountsRecord)>>;

    // --- maintenance ----------------------------------------------------------
    /// Expired cache rows, finished inbox rows created before `now` minus a
    /// day, and `crypto_key_address` rows whose address no longer belongs to
    /// the key's account. Returns how many rows went.
    async fn purge_crypto(&self, now: i64) -> CryptoResult<u64>;
    /// The job lease of `Store::claim_job`, for the `crypto-purge` job.
    async fn claim_crypto_job(
        &self,
        name: &str,
        owner: &str,
        now: i64,
        until: i64,
    ) -> CryptoResult<bool>;
}
