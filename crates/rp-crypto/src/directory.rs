//! The seam to the contacts design (docs/crypto.md 3.4). `rp-crypto` does
//! not depend on `rp-contacts`; the `rustpost` binary implements this trait
//! over `rp_contacts::Contacts`.

use async_trait::async_trait;
use rp_store::Account;

/// The media type of a binary OpenPGP key.
pub const MEDIA_PGP_KEYS: &str = "application/pgp-keys";
/// The media type of a DER certificate.
pub const MEDIA_PKIX_CERT: &str = "application/pkix-cert";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContactOrigin {
    /// The user's own address books.
    Personal,
    /// Books shared with the user.
    Shared,
    /// The global address list.
    Directory,
}

/// A key found in contacts or the GAL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactKey {
    pub address: String,
    pub media_type: String,
    pub data: Vec<u8>,
    pub origin: ContactOrigin,
}

/// A key to publish in the account's directory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryKey {
    pub media_type: String,
    pub data: Vec<u8>,
}

#[async_trait]
pub trait Directory: Send + Sync + 'static {
    /// Keys stored in the user's contacts (vCard KEY) and the GAL for these
    /// addresses: whatever `Contacts::keys_for(account, addresses)` returns.
    async fn keys_for(
        &self,
        account: &Account,
        addresses: &[String],
    ) -> anyhow::Result<Vec<ContactKey>>;
    /// Replaces the account's published keys in its directory entry:
    /// `Contacts::publish_directory_keys`. Media types
    /// `application/pgp-keys` (binary OpenPGP) and `application/pkix-cert`.
    async fn publish(&self, account: &Account, keys: Vec<DirectoryKey>) -> anyhow::Result<()>;
}

/// The directory of a server without contacts: lookups say
/// `contacts: unavailable` and publication waits (the keys stay marked
/// unsynced, so the daily purge publishes them once a real directory is
/// there).
pub struct Unavailable;

#[async_trait]
impl Directory for Unavailable {
    async fn keys_for(&self, _: &Account, _: &[String]) -> anyhow::Result<Vec<ContactKey>> {
        anyhow::bail!("contacts are not available on this server")
    }

    async fn publish(&self, _: &Account, _: Vec<DirectoryKey>) -> anyhow::Result<()> {
        anyhow::bail!("contacts are not available on this server")
    }
}
