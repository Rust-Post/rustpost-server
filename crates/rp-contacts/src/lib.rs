//! The contacts domain and the directory (docs/contacts.md, section 3): the
//! only API that reads or changes address books, cards, shares, recent
//! recipients and directory keys. CardDAV (`rp-dav`) and JMAP (`rp-jmap`)
//! are thin layers over it, as they are over `rp-calendar`.
//!
//! Every operation takes the [`Actor`] asking and goes through one
//! permission check ([`access`]); there is no unchecked variant. Writes
//! publish the owner's account on the bus after they commit.

pub mod access;
mod books;
mod cards;
pub mod directory;
mod keys;
pub mod recent;
pub mod suggest;

pub use books::{valid_name, valid_slug};
pub use cards::{derived_uid, resource_name_for, valid_resource_name};
pub use directory::{
    DirSyncPage, Directory, DirectoryKey, Entry, Field, Filter, Page, Query, View,
};
pub use keys::{AddressKeys, FoundKey, KeySource, NewDirectoryKey};
pub use rp_core::{AccountId, AddressBookId, CardId, OrgId, Seq};
pub use rp_store::Account;
pub use rp_vcard::{BinaryData, Card, Kind, VCardError, Version};
pub use suggest::{Suggestion, SuggestionSource};

use rp_blob::{BlobError, BlobStore};
use rp_bus::Bus;
use rp_store::StoreError;
use rp_store::contacts::{ContactRefusal, ContactStore, ContactStoreError};
use std::sync::Arc;
use thiserror::Error;

/// Tombstones are kept this long, in seconds (30 days).
pub const TOMBSTONE_RETENTION: i64 = 30 * 86_400;
/// Recent recipients not used for this long are deleted (365 days).
pub const RECENT_RETENTION: i64 = 365 * 86_400;
/// Octets of vCard text per card, placeholders expanded.
pub const MAX_CARD_SIZE: usize = rp_vcard::Limits::STORED.max_size;
/// A photo uploaded through JMAP.
pub const MAX_PHOTO_SIZE: usize = 256 * 1024;
/// An imported `.vcf` file.
pub const MAX_IMPORT_SIZE: usize = 5 * 1024 * 1024;
pub const MAX_IMPORT_CARDS: usize = 5_000;
/// Addresses one key lookup may ask for.
pub const MAX_KEY_ADDRESSES: usize = 100;

/// Settings of the `[contacts]` section.
#[derive(Clone, Debug)]
pub struct Config {
    /// Whether the CardDAV home lists `directory/` (docs/contacts.md 4.1).
    pub dav_directory: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            dav_directory: true,
        }
    }
}

/// Who is asking. Every operation takes it; there is no unchecked variant.
#[derive(Clone, Copy, Debug)]
pub struct Actor<'a> {
    pub account: &'a Account,
}

impl<'a> Actor<'a> {
    pub fn new(account: &'a Account) -> Self {
        Self { account }
    }
}

/// An address book: one of an account, or the directory of an
/// organization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BookRef {
    Own { owner: AccountId, id: AddressBookId },
    Directory { org: OrgId },
}

/// What the viewer may do with a book.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Owner,
    Write,
    Read,
}

impl Access {
    pub fn can_write(self) -> bool {
        matches!(self, Access::Owner | Access::Write)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareAccess {
    Read,
    Write,
}

impl ShareAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            ShareAccess::Read => rp_store::contacts::ACCESS_READ,
            ShareAccess::Write => rp_store::contacts::ACCESS_WRITE,
        }
    }

    fn parse(value: &str) -> Self {
        if value == rp_store::contacts::ACCESS_WRITE {
            ShareAccess::Write
        } else {
            ShareAccess::Read
        }
    }
}

/// An address book as one user sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookView {
    pub owner: AccountId,
    pub id: AddressBookId,
    pub slug: String,
    /// The viewer's name for it: a sharee's own, else the owner's.
    pub name: String,
    pub description: Option<String>,
    pub sort_order: u32,
    pub is_default: bool,
    /// Always true for the owner.
    pub is_subscribed: bool,
    pub access: Access,
    pub modseq: Seq,
    pub tombstone_floor: Seq,
    /// Filled for the owner only.
    pub shares: Vec<Share>,
}

impl BookView {
    pub fn book_ref(&self) -> BookRef {
        BookRef::Own {
            owner: self.owner,
            id: self.id,
        }
    }

    /// `"<modseq>"`, quotes included: the ctag.
    pub fn ctag(&self) -> String {
        format!("\"{}\"", self.modseq)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    pub grantee: AccountId,
    pub login: String,
    pub display_name: String,
    pub access: ShareAccess,
}

/// A new address book. `slug` is the CardDAV path segment; `None` makes a
/// lowercase UUID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewBook {
    pub name: String,
    pub slug: Option<String>,
    pub description: Option<String>,
    pub sort_order: u32,
}

impl NewBook {
    pub fn named(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            slug: None,
            description: None,
            sort_order: 0,
        }
    }
}

/// `None` leaves a field alone; `Some(None)` clears it. The owner changes
/// `name`, `description` and `sort_order`; a sharee `name` (`Some(None)`
/// shows the owner's again), `sort_order` and `is_subscribed`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BookChange {
    pub name: Option<Option<String>>,
    pub description: Option<Option<String>>,
    pub sort_order: Option<u32>,
    pub is_subscribed: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardMeta {
    pub owner: AccountId,
    pub book: AddressBookId,
    pub id: CardId,
    pub resource_name: String,
    pub uid: String,
    pub version: Version,
    pub modseq: Seq,
    /// Served size, placeholders expanded.
    pub size: u64,
    pub created_at: i64,
    pub updated_at: i64,
    pub kind: Kind,
    pub display_name: String,
    pub primary_email: Option<String>,
    pub organization: Option<String>,
    pub has_photo: bool,
    pub has_key: bool,
}

impl CardMeta {
    /// `"<id>-<modseq>"`, quotes included: a strong validator, the same
    /// for every reader and every vCard version (docs/contacts.md 2.5).
    pub fn etag(&self) -> String {
        format!("\"{}-{}\"", self.id, self.modseq)
    }

    fn from_record(owner: AccountId, record: rp_store::contacts::CardMetaRecord) -> Self {
        Self {
            owner,
            book: record.book_id,
            id: record.id,
            resource_name: record.resource_name,
            uid: record.uid,
            version: Version::parse(&record.version).unwrap_or(Version::V3),
            modseq: record.modseq,
            size: record.size,
            created_at: record.created_at,
            updated_at: record.updated_at,
            kind: Kind::from_value(&record.kind),
            display_name: record.display_name,
            primary_email: record.primary_email,
            organization: record.organization,
            has_photo: record.has_photo,
            has_key: record.has_key,
        }
    }
}

/// A card with its placeholders expanded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredCard {
    pub meta: CardMeta,
    pub card: Card,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Precondition {
    None,
    /// An ETag as the client sent it, or `*`.
    IfMatch(String),
    IfNoneMatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutResult {
    pub meta: CardMeta,
    pub created: bool,
    /// The stored text differs from the card's own text. Contacts stores
    /// the card as given, so this is false; protocol layers compare the
    /// stored text with their request body (docs/contacts.md 2.5).
    pub rewritten: bool,
}

/// Changes after a sync token.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncPage {
    pub changed: Vec<CardMeta>,
    /// Resource names deleted or moved away.
    pub removed: Vec<String>,
    pub token: Seq,
    pub more: bool,
}

/// How cards (and directory entries) are sorted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SortBy {
    /// Folded "given surname".
    #[default]
    Given,
    /// Folded "surname given".
    Surname,
    /// Cards only; the directory sorts these as `Given`.
    Created,
    Updated,
}

/// A filter over cards (docs/contacts.md 5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardFilter {
    And(Vec<CardFilter>),
    Or(Vec<CardFilter>),
    Not(Box<CardFilter>),
    InBook(AddressBookId),
    Uid(String),
    /// A member value exactly as stored.
    HasMember(String),
    /// `individual`, `group`, `org`…
    Kind(String),
    /// Every word a prefix of some token of the card (section 2.9).
    Text(String),
    /// The same, over the name only.
    Name(String),
    /// The same, over the organization only.
    Organization(String),
    /// With an `@`: the exact address, case-insensitive. Without: a prefix
    /// of an address.
    Email(String),
    /// A prefix of a phone number's digits.
    Phone(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardQuery {
    /// `None`: every card the actor can read in that account.
    pub filter: Option<CardFilter>,
    pub sort: SortBy,
    pub ascending: bool,
    pub position: u64,
    pub limit: usize,
    pub calculate_total: bool,
}

impl Default for CardQuery {
    fn default() -> Self {
        Self {
            filter: None,
            sort: SortBy::Given,
            ascending: true,
            position: 0,
            limit: 500,
            calculate_total: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QueryPage {
    pub ids: Vec<CardId>,
    pub position: u64,
    pub total: Option<u64>,
}

/// What an import does with a card whose UID the account already has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OnDuplicate {
    #[default]
    Skip,
    /// Replace the existing card when it is in the same book; else skip.
    Replace,
    /// Store it with a new UID.
    Copy,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped {
    pub index: usize,
    pub uid: String,
    pub existing: CardId,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Index in the file → the new (or replaced) card.
    pub created: Vec<(usize, CardId)>,
    pub skipped: Vec<Skipped>,
    /// Index in the file → why the card was not stored.
    pub not_created: Vec<(usize, ContactsErrorKind)>,
    pub old_state: Seq,
    pub new_state: Seq,
}

/// A copyable summary of a [`ContactsError`], for reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContactsErrorKind {
    Invalid(VCardError),
    Refused(Refusal),
    Other(String),
}

/// One resolved member of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub name: Option<String>,
    pub email: String,
    /// The card it resolved to, if any.
    pub card: Option<CardId>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Expansion {
    pub members: Vec<Member>,
    /// Members that are not a card with an address nor a `mailto:` URI.
    pub unresolved: u32,
}

/// JMAP states of the contact kinds of one account.
pub use rp_store::contacts::ContactStates;

/// Why a change was refused (docs/contacts.md 3.2). Each protocol maps
/// these to its own errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The UID is taken in the account; `existing` is that card's id, in
    /// decimal.
    UidConflict {
        existing: String,
    },
    UidChanged,
    TooLarge,
    TooManyCards,
    TooManyBooks,
    TooManyShares,
    TooManyMembers,
    DefaultBook,
    BookHasCards,
    /// A book name or resource name that is not allowed.
    InvalidName,
    InvalidSlug,
    NotAnImage,
    PhotoTooLarge,
    NotLocalUser,
    ShareWithSelf,
    ReadOnlyDirectory,
    TooManyKeys,
    KeyTooLarge,
    NotAGroup,
    /// A directory filter without an indexable term (section 3.3).
    FilterTooBroad,
}

#[derive(Debug, Error)]
pub enum ContactsError {
    #[error("not found")]
    NotFound,
    #[error("forbidden")]
    Forbidden,
    #[error("precondition failed")]
    PreconditionFailed,
    #[error("refused: {0:?}")]
    Refused(Refusal),
    #[error("invalid vCard: {0}")]
    Invalid(VCardError),
    #[error(transparent)]
    Store(StoreError),
    #[error(transparent)]
    Blob(#[from] BlobError),
}

impl ContactsError {
    pub fn kind(&self) -> ContactsErrorKind {
        match self {
            Self::Invalid(e) => ContactsErrorKind::Invalid(e.clone()),
            Self::Refused(r) => ContactsErrorKind::Refused(r.clone()),
            other => ContactsErrorKind::Other(other.to_string()),
        }
    }
}

pub type Result<T> = std::result::Result<T, ContactsError>;

impl From<StoreError> for ContactsError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound(_) => ContactsError::NotFound,
            other => ContactsError::Store(other),
        }
    }
}

impl From<ContactStoreError> for ContactsError {
    fn from(error: ContactStoreError) -> Self {
        match error {
            ContactStoreError::Store(error) => error.into(),
            ContactStoreError::Refused(why) => match why {
                ContactRefusal::PreconditionFailed | ContactRefusal::DestinationExists => {
                    ContactsError::PreconditionFailed
                }
                ContactRefusal::UidConflict { id, .. } => {
                    ContactsError::Refused(Refusal::UidConflict {
                        existing: id.to_string(),
                    })
                }
                ContactRefusal::UidChanged => ContactsError::Refused(Refusal::UidChanged),
                ContactRefusal::TooManyCards => ContactsError::Refused(Refusal::TooManyCards),
                ContactRefusal::TooManyBooks => ContactsError::Refused(Refusal::TooManyBooks),
                ContactRefusal::TooManyShares => ContactsError::Refused(Refusal::TooManyShares),
                ContactRefusal::DefaultBook => ContactsError::Refused(Refusal::DefaultBook),
                ContactRefusal::BookHasCards => ContactsError::Refused(Refusal::BookHasCards),
                ContactRefusal::SlugTaken => ContactsError::Refused(Refusal::InvalidSlug),
                ContactRefusal::TooManyKeys => ContactsError::Refused(Refusal::TooManyKeys),
                ContactRefusal::KeyTooLarge => ContactsError::Refused(Refusal::KeyTooLarge),
            },
        }
    }
}

impl From<VCardError> for ContactsError {
    fn from(error: VCardError) -> Self {
        match error {
            VCardError::TooLarge => ContactsError::Refused(Refusal::TooLarge),
            VCardError::TooManyMembers => ContactsError::Refused(Refusal::TooManyMembers),
            other => ContactsError::Invalid(other),
        }
    }
}

#[derive(Clone)]
pub struct Contacts {
    pub(crate) store: Arc<dyn ContactStore>,
    pub(crate) blobs: Arc<dyn BlobStore>,
    pub(crate) bus: Arc<dyn Bus>,
    pub(crate) config: Config,
    pub(crate) directory: Directory,
}

impl Contacts {
    pub fn new(
        store: Arc<dyn ContactStore>,
        blobs: Arc<dyn BlobStore>,
        bus: Arc<dyn Bus>,
        config: Config,
    ) -> Self {
        Self {
            directory: Directory::new(store.clone()),
            store,
            blobs,
            bus,
            config,
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The directory (GAL), for every protocol.
    pub fn directory(&self) -> &Directory {
        &self.directory
    }

    /// The directory view of the actor: its own organization.
    pub fn directory_view(&self, actor: &Actor<'_>) -> View {
        View::Authenticated {
            org: actor.account.org_id,
            viewer: actor.account.id,
        }
    }

    /// Wakes sessions of the account after a commit.
    pub(crate) fn changed(&self, owner: AccountId) {
        self.bus.publish(owner);
    }

    /// The JMAP states of the actor's own account, or of an owner whose
    /// books the actor can see.
    pub async fn states(&self, actor: &Actor<'_>, owner: AccountId) -> Result<ContactStates> {
        if owner != actor.account.id && self.books_of(actor, owner).await?.is_empty() {
            return Err(ContactsError::NotFound);
        }
        Ok(self.store.contact_states(owner).await?)
    }

    /// Every address of an account, lowercase, the login first.
    pub async fn addresses(&self, account: AccountId) -> Result<Vec<String>> {
        Ok(self.store.contact_account_addresses(account).await?)
    }

    /// An enabled local account, for shares and principals.
    pub async fn account(&self, id: AccountId) -> Result<Option<Account>> {
        Ok(self
            .store
            .contact_account(id)
            .await?
            .filter(|a| !a.disabled)
            .map(|a| a.account))
    }

    // --- jobs ------------------------------------------------------------

    /// Brings up to `limit` directory entries' tokens and sort keys up to
    /// date (docs/contacts.md 2.9). Idempotent; returns how many it wrote.
    pub async fn index_directory(&self, limit: usize) -> Result<usize> {
        self.directory.index(limit).await
    }

    /// Deletes tombstones older than [`TOMBSTONE_RETENTION`] (raising each
    /// floor) and recent recipients unused for [`RECENT_RETENTION`].
    pub async fn purge(&self, now: i64) -> Result<u64> {
        Ok(self
            .store
            .purge_contacts(now - TOMBSTONE_RETENTION, now - RECENT_RETENTION)
            .await?)
    }
}

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
