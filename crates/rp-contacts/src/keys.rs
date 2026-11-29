//! The key lookup seam for the crypto design (docs/contacts.md 3.5).

use crate::{
    Access, AccountId, Actor, AddressBookId, BinaryData, CardId, Contacts, ContactsError, Result,
    unix_now,
};
use rp_store::contacts::{MAX_DIRECTORY_KEY_SIZE, MAX_DIRECTORY_KEYS};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeySource {
    Personal {
        book: AddressBookId,
        card: CardId,
    },
    Shared {
        owner: AccountId,
        book: AddressBookId,
        card: CardId,
    },
    Directory {
        entry: i64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundKey {
    pub source: KeySource,
    /// From MEDIATYPE (4.0), TYPE (3.0: PGP-KEYS, X509…), the data: URI,
    /// or sniffed: 'application/pgp-keys', 'application/pkix-cert', or
    /// None.
    pub media_type: Option<String>,
    /// Inline bytes, or a URI that is never fetched.
    pub data: BinaryData,
    pub card_uid: String,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressKeys {
    /// Lowercase, as asked.
    pub address: String,
    pub keys: Vec<FoundKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDirectoryKey {
    pub media_type: String,
    pub data: Vec<u8>,
}

impl Contacts {
    /// For each address (at most 100; the rest are ignored), the KEY values
    /// of every card the actor can read whose EMAIL is that address (own
    /// and subscribed shared books), then the keys the address's directory
    /// entry published, in that order. Addresses with nothing found are
    /// returned with an empty list. Contacts does not parse, verify or rank
    /// keys: that is crypto's job.
    pub async fn keys_for(
        &self,
        actor: &Actor<'_>,
        addresses: &[String],
    ) -> Result<Vec<AddressKeys>> {
        let books = self.books(actor).await?;
        let own: Vec<AddressBookId> = books
            .iter()
            .filter(|b| b.access == Access::Owner)
            .map(|b| b.id)
            .collect();
        let mut shared: Vec<(AccountId, Vec<AddressBookId>)> = Vec::new();
        for b in books
            .iter()
            .filter(|b| b.access != Access::Owner && b.is_subscribed)
        {
            match shared.iter_mut().find(|(o, _)| *o == b.owner) {
                Some((_, list)) => list.push(b.id),
                None => shared.push((b.owner, vec![b.id])),
            }
        }
        let view = self.directory_view(actor);
        let mut out = Vec::new();
        for address in addresses.iter().take(crate::MAX_KEY_ADDRESSES) {
            let address = address.trim().to_lowercase();
            let mut keys = Vec::new();
            let mut sources: Vec<(AccountId, Vec<AddressBookId>, bool)> =
                vec![(actor.account.id, own.clone(), true)];
            sources.extend(shared.iter().map(|(o, l)| (*o, l.clone(), false)));
            for (owner, books, personal) in sources {
                let metas = self.store.cards_with_email(owner, &books, &address).await?;
                for meta in metas.into_iter().filter(|m| m.has_key) {
                    let card = match self.card(actor, owner, meta.id).await {
                        Ok(card) => card,
                        Err(ContactsError::NotFound) => continue,
                        Err(e) => return Err(e),
                    };
                    for key in card.card.keys() {
                        keys.push(FoundKey {
                            source: if personal {
                                KeySource::Personal {
                                    book: meta.book_id,
                                    card: meta.id,
                                }
                            } else {
                                KeySource::Shared {
                                    owner,
                                    book: meta.book_id,
                                    card: meta.id,
                                }
                            },
                            media_type: key.media_type,
                            data: key.data,
                            card_uid: meta.uid.clone(),
                            updated_at: meta.updated_at,
                        });
                    }
                }
            }
            for id in self.store.directory_by_email(view.org(), &address).await? {
                let Some(entry) = self.directory.entry(&view, id).await? else {
                    continue;
                };
                if !entry.has_keys {
                    continue;
                }
                for key in self.directory.keys(view.org(), id).await? {
                    keys.push(FoundKey {
                        source: KeySource::Directory { entry: id },
                        media_type: Some(key.media_type),
                        data: BinaryData::Inline(key.data),
                        card_uid: entry.uid.clone(),
                        updated_at: entry.updated_at,
                    });
                }
            }
            out.push(AddressKeys { address, keys });
        }
        Ok(out)
    }

    /// Replaces the keys the actor publishes in its directory entry (at
    /// most 4, 64 KiB each). The crypto design decides when and what to
    /// publish.
    pub async fn publish_directory_keys(
        &self,
        actor: &Actor<'_>,
        keys: Vec<NewDirectoryKey>,
    ) -> Result<()> {
        if keys.len() > MAX_DIRECTORY_KEYS {
            return Err(ContactsError::Refused(crate::Refusal::TooManyKeys));
        }
        if keys.iter().any(|k| k.data.len() > MAX_DIRECTORY_KEY_SIZE) {
            return Err(ContactsError::Refused(crate::Refusal::KeyTooLarge));
        }
        let keys = keys
            .into_iter()
            .map(|k| (k.media_type.trim().to_ascii_lowercase(), k.data))
            .collect();
        self.store
            .set_directory_keys(actor.account.id, keys, unix_now())
            .await?;
        Ok(())
    }
}
