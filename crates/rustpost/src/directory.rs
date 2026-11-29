//! The seam between crypto and contacts (docs/crypto.md 3.4): rp-crypto's
//! `Directory` trait over `rp_contacts::Contacts::keys_for` and
//! `publish_directory_keys`.

use async_trait::async_trait;
use rp_contacts::{BinaryData, Contacts, KeySource, NewDirectoryKey};
use rp_crypto::directory::{MEDIA_PGP_KEYS, MEDIA_PKIX_CERT};
use rp_crypto::{ContactKey, ContactOrigin, DirectoryKey};
use rp_store::Account;

/// What contacts takes per directory entry (docs/contacts.md 2.4).
const MAX_KEYS: usize = 4;
const MAX_KEY_SIZE: usize = 64 * 1024;

pub struct ContactsDirectory(pub Contacts);

/// A KEY without a media type: certificates are DER (a SEQUENCE), OpenPGP
/// keys binary packets or armor.
fn sniff(data: &[u8]) -> &'static str {
    if data.first() == Some(&0x30) {
        MEDIA_PKIX_CERT
    } else {
        MEDIA_PGP_KEYS
    }
}

#[async_trait]
impl rp_crypto::Directory for ContactsDirectory {
    async fn keys_for(
        &self,
        account: &Account,
        addresses: &[String],
    ) -> anyhow::Result<Vec<ContactKey>> {
        let actor = rp_contacts::Actor::new(account);
        let found = self.0.keys_for(&actor, addresses).await?;
        let mut keys = Vec::new();
        for address in found {
            for key in address.keys {
                // URIs are never fetched.
                let BinaryData::Inline(data) = key.data else {
                    continue;
                };
                let media_type = key.media_type.unwrap_or_else(|| sniff(&data).to_owned());
                keys.push(ContactKey {
                    address: address.address.clone(),
                    media_type,
                    data,
                    origin: match key.source {
                        KeySource::Personal { .. } => ContactOrigin::Personal,
                        KeySource::Shared { .. } => ContactOrigin::Shared,
                        KeySource::Directory { .. } => ContactOrigin::Directory,
                    },
                });
            }
        }
        Ok(keys)
    }

    async fn publish(&self, account: &Account, keys: Vec<DirectoryKey>) -> anyhow::Result<()> {
        let actor = rp_contacts::Actor::new(account);
        // rp-crypto lists the default keys first.
        let keys = keys
            .into_iter()
            .filter(|key| key.data.len() <= MAX_KEY_SIZE)
            .take(MAX_KEYS)
            .map(|key| NewDirectoryKey {
                media_type: key.media_type,
                data: key.data,
            })
            .collect();
        Ok(self.0.publish_directory_keys(&actor, keys).await?)
    }
}
