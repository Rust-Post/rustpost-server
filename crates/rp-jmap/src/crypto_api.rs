//! What the crypto methods need from the crypto domain (docs/crypto.md
//! section 3), as a trait: `rp_crypto::Crypto` implements it in production,
//! and an in-memory double does in tests.
//!
//! The types are `rp-crypto`'s.

use async_trait::async_trait;
use rp_core::Seq;
use rp_mail::Account;

pub use rp_crypto::{
    AutocryptState, Candidate, ContactsStatus, CryptoError, KeyChange, KeyError, KeyId, KeyInfo,
    KeyKind, KeyStatus, Lookup, LookupSource, NewKey, OwnKey, PeerKey, PeerKeyId, PeerSource,
    PkiKind, PkiRequest, PkiResponse, Policy, PreferEncrypt, Refusal, RemoteStatus, Result,
    SecretBundle, SecretFormat, Settings, SettingsChange, TrustRoot,
};

/// The operations of `rp_crypto::Crypto` that the webmail API calls.
#[async_trait]
pub trait CryptoApi: Send + Sync + 'static {
    /// The JMAP state of one kind of crypto object (`rp_crypto::KIND_*`).
    async fn state(&self, actor: &Account, kind: &str) -> Result<Seq>;
    /// The account's domains with WKD on (the session's `wkdDomains`).
    async fn wkd_domains(&self, actor: &Account) -> Result<Vec<String>>;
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

/// Production: every call goes to the crypto domain as it is.
#[async_trait]
impl CryptoApi for rp_crypto::Crypto {
    async fn state(&self, actor: &Account, kind: &str) -> Result<Seq> {
        rp_crypto::Crypto::state(self, actor, kind).await
    }
    async fn wkd_domains(&self, actor: &Account) -> Result<Vec<String>> {
        rp_crypto::Crypto::wkd_domains(self, actor).await
    }
    async fn keys(&self, actor: &Account) -> Result<Vec<OwnKey>> {
        rp_crypto::Crypto::keys(self, actor).await
    }
    async fn add_key(&self, actor: &Account, new: NewKey) -> Result<OwnKey> {
        rp_crypto::Crypto::add_key(self, actor, new).await
    }
    async fn update_key(&self, actor: &Account, id: KeyId, change: KeyChange) -> Result<OwnKey> {
        rp_crypto::Crypto::update_key(self, actor, id, change).await
    }
    async fn remove_key(&self, actor: &Account, id: KeyId) -> Result<()> {
        rp_crypto::Crypto::remove_key(self, actor, id).await
    }
    async fn secret(&self, actor: &Account, id: KeyId) -> Result<Option<SecretBundle>> {
        rp_crypto::Crypto::secret(self, actor, id).await
    }
    async fn peer_keys(&self, actor: &Account, address: Option<&str>) -> Result<Vec<PeerKey>> {
        rp_crypto::Crypto::peer_keys(self, actor, address).await
    }
    async fn add_peer_key(
        &self,
        actor: &Account,
        kind: KeyKind,
        address: &str,
        public: Vec<u8>,
        chain: Vec<Vec<u8>>,
        source: PeerSource,
        verified: bool,
    ) -> Result<PeerKey> {
        rp_crypto::Crypto::add_peer_key(self, actor, kind, address, public, chain, source, verified)
            .await
    }
    async fn set_peer_verified(
        &self,
        actor: &Account,
        id: PeerKeyId,
        verified: bool,
    ) -> Result<PeerKey> {
        rp_crypto::Crypto::set_peer_verified(self, actor, id, verified).await
    }
    async fn remove_peer_key(&self, actor: &Account, id: PeerKeyId) -> Result<()> {
        rp_crypto::Crypto::remove_peer_key(self, actor, id).await
    }
    async fn lookup(
        &self,
        actor: &Account,
        addresses: &[String],
        kinds: &[KeyKind],
        remote: bool,
    ) -> Result<Vec<Lookup>> {
        rp_crypto::Crypto::lookup(self, actor, addresses, kinds, remote).await
    }
    async fn lookup_fingerprints(
        &self,
        actor: &Account,
        fingerprints: &[String],
    ) -> Result<Vec<Lookup>> {
        rp_crypto::Crypto::lookup_fingerprints(self, actor, fingerprints).await
    }
    async fn wkd_enabled(&self, domain: &str) -> Result<bool> {
        rp_crypto::Crypto::wkd_enabled(self, domain).await
    }
    async fn settings(&self, actor: &Account) -> Result<Settings> {
        rp_crypto::Crypto::settings(self, actor).await
    }
    async fn set_settings(&self, actor: &Account, change: SettingsChange) -> Result<Settings> {
        rp_crypto::Crypto::set_settings(self, actor, change).await
    }
    async fn policy(&self) -> Result<Policy> {
        rp_crypto::Crypto::policy(self).await
    }
    async fn trust_roots(&self) -> Result<Vec<TrustRoot>> {
        rp_crypto::Crypto::trust_roots(self).await
    }
    async fn pki_fetch(
        &self,
        actor: &Account,
        requests: Vec<PkiRequest>,
    ) -> Result<Vec<PkiResponse>> {
        rp_crypto::Crypto::pki_fetch(self, actor, requests).await
    }
}
