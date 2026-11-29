//! Contacts storage (docs/contacts.md, sections 2 and 3). A trait of its
//! own so contact code never touches the mail or calendar traits. Only
//! `rp-contacts` may call it: permissions, validation and vCard handling
//! live there, and the store only enforces what must hold under
//! concurrency (preconditions, UID uniqueness, limits, blob references),
//! inside the change's transaction.
//!
//! Every per-account change reserves from the owner's `change_seq`, which
//! takes the account row lock. Changes that also log in another account (a
//! share starts or ends) lock the accounts in id order. The directory is
//! kept by the account operations of the main store; this trait only reads
//! it, except for the token job and the published keys, and the
//! `directory` row is always the last lock a transaction takes.

use crate::{Account, StoreError};
use async_trait::async_trait;
use rp_core::{AccountId, AddressBookId, BlobHash, CardId, OrgId, Seq};

/// Address books per account (docs/contacts.md 2.11).
pub const MAX_BOOKS: i64 = 50;
/// Cards per address book.
pub const MAX_CARDS: i64 = 50_000;
/// Shares per address book.
pub const MAX_SHARES: i64 = 100;
/// Keys an account publishes in the directory, and their size.
pub const MAX_DIRECTORY_KEYS: usize = 4;
pub const MAX_DIRECTORY_KEY_SIZE: usize = 65_536;
/// Recent recipients kept per account.
pub const MAX_RECENT: i64 = 500;

/// `change_log` kinds.
pub const KIND_ADDRESS_BOOK: &str = "address_book";
pub const KIND_CONTACT_CARD: &str = "contact_card";
/// Logged in the sharee's account when a share starts or ends.
pub const KIND_ADDRESS_BOOK_SHARE: &str = "address_book_share";

pub const ACCESS_READ: &str = "read";
pub const ACCESS_WRITE: &str = "write";

/// Why the store refused a contacts change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContactRefusal {
    /// The card is not in the expected version (or exists, or does not).
    PreconditionFailed,
    /// A card of the account (in any book) has this UID.
    UidConflict {
        id: CardId,
        book: AddressBookId,
        resource_name: String,
    },
    /// A replace would change the resource's UID.
    UidChanged,
    TooManyCards,
    TooManyBooks,
    TooManyShares,
    DefaultBook,
    BookHasCards,
    /// The account has a book with this slug.
    SlugTaken,
    /// A move's destination name is taken.
    DestinationExists,
    TooManyKeys,
    KeyTooLarge,
}

#[derive(Debug, thiserror::Error)]
pub enum ContactStoreError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("refused: {0:?}")]
    Refused(ContactRefusal),
}

pub type ContactResult<T> = std::result::Result<T, ContactStoreError>;

/// An account as contacts need it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContactAccount {
    pub account: Account,
    pub disabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressBookRecord {
    pub id: AddressBookId,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub sort_order: i64,
    pub is_default: bool,
    pub created_at: i64,
    /// The ctag and sync token.
    pub modseq: Seq,
    pub tombstone_floor: Seq,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewAddressBook {
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub sort_order: i64,
    pub now: i64,
}

/// `None` leaves a field alone; `Some(None)` clears it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddressBookUpdate {
    pub name: Option<String>,
    pub description: Option<Option<String>>,
    pub sort_order: Option<i64>,
}

/// A share and the sharee's own view of the book.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookShareRecord {
    pub owner: AccountId,
    pub book_id: AddressBookId,
    pub grantee: AccountId,
    pub grantee_login: String,
    pub grantee_name: String,
    /// [`ACCESS_READ`] or [`ACCESS_WRITE`].
    pub access: String,
    pub created_at: i64,
    pub name: Option<String>,
    pub sort_order: i64,
    pub is_subscribed: bool,
}

/// The sharee's view of a share. `Some(None)` clears the name override.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BookShareViewUpdate {
    pub name: Option<Option<String>>,
    pub sort_order: Option<i64>,
    pub is_subscribed: Option<bool>,
}

/// A book shared with an account, with its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedBook {
    pub owner: ContactAccount,
    pub book: AddressBookRecord,
    pub share: BookShareRecord,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardMetaRecord {
    pub id: CardId,
    pub book_id: AddressBookId,
    pub resource_name: String,
    pub uid: String,
    /// `3.0` or `4.0`.
    pub version: String,
    /// Served size, placeholders expanded.
    pub size: u64,
    pub modseq: Seq,
    pub created_at: i64,
    pub updated_at: i64,
    pub kind: String,
    pub display_name: String,
    pub primary_email: Option<String>,
    pub organization: Option<String>,
    pub has_photo: bool,
    pub has_key: bool,
    pub is_me: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardRecord {
    pub meta: CardMetaRecord,
    /// The stored text, with placeholder lines.
    pub vcard: String,
    /// The blob of each placeholder, by index (`X-RUSTPOST-BLOB:<n>`).
    pub blobs: Vec<BlobHash>,
}

/// A binary value of a card, already written to the blob store under the
/// owner's organization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCardBlob {
    pub hash: BlobHash,
    pub size: u64,
}

/// A card to create or replace, with what `rp-vcard` indexed of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCard {
    pub book_id: AddressBookId,
    pub resource_name: String,
    pub uid: String,
    pub version: String,
    /// The stored text, with placeholder lines.
    pub vcard: String,
    /// Served size.
    pub size: u64,
    pub kind: String,
    pub display_name: String,
    pub sort_given: String,
    pub sort_surname: String,
    pub organization: Option<String>,
    /// Lowercase, the preferred one first.
    pub emails: Vec<String>,
    pub tokens: Vec<String>,
    pub members: Vec<String>,
    pub has_photo: bool,
    pub has_key: bool,
    /// One per placeholder, by index.
    pub blobs: Vec<NewCardBlob>,
    pub now: i64,
}

/// What must be true of the resource for a write to go ahead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// Whatever is there.
    Any,
    /// Nothing is at that name.
    Absent,
    /// The card at that name is this version.
    Version { id: CardId, modseq: Seq },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardPutOutcome {
    pub meta: CardMetaRecord,
    pub created: bool,
}

/// One page of changes to a book after a sync token.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CardChangesPage {
    /// Cards created or changed, by ascending modseq.
    pub changed: Vec<CardMetaRecord>,
    /// Resource names deleted or moved away.
    pub removed: Vec<String>,
    /// The token to continue from.
    pub token: Seq,
    /// Changes remain after `token`.
    pub more: bool,
}

/// A filter over the cards of one account, evaluated in SQL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardFilter {
    All(Vec<CardFilter>),
    Any(Vec<CardFilter>),
    Not(Box<CardFilter>),
    InBook(AddressBookId),
    Uid(String),
    /// A member value, exactly.
    HasMember(String),
    /// The `kind` column.
    Kind(String),
    /// Every prefix must start some token of the card.
    Tokens(Vec<String>),
    /// An address of the card, exactly (lowercase).
    Email(String),
    /// A prefix of an address of the card (lowercase).
    EmailPrefix(String),
    /// A card id, exactly.
    Id(CardId),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CardSort {
    #[default]
    Given,
    Surname,
    Created,
    Updated,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardQueryRecord {
    pub filter: CardFilter,
    pub sort: CardSort,
    pub ascending: bool,
    pub position: u64,
    pub limit: u64,
    pub calculate_total: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CardQueryPage {
    pub ids: Vec<CardId>,
    pub total: Option<u64>,
}

/// The JMAP states of one account's contact kinds (`account_state`), 0
/// where nothing was logged yet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ContactStates {
    pub address_book: Seq,
    pub contact_card: Seq,
    pub address_book_share: Seq,
}

/// A recent recipient (docs/contacts.md 2.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentRecord {
    pub address: String,
    pub name: Option<String>,
    pub send_count: i64,
    pub first_sent_at: i64,
    pub last_sent_at: i64,
}

// --- the directory -------------------------------------------------------

/// The directory fields an administrator sets (docs/contacts.md 6.1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryFields {
    pub hidden: bool,
    pub given_name: Option<String>,
    pub surname: Option<String>,
    pub title: Option<String>,
    pub department: Option<String>,
    pub work_phone: Option<String>,
    pub mobile_phone: Option<String>,
}

/// A change to them. `None` leaves a field alone; `Some(None)` clears it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryUpdate {
    pub hidden: Option<bool>,
    pub given_name: Option<Option<String>>,
    pub surname: Option<Option<String>>,
    pub title: Option<Option<String>>,
    pub department: Option<Option<String>>,
    pub work_phone: Option<Option<String>>,
    pub mobile_phone: Option<Option<String>>,
}

impl DirectoryUpdate {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryEntryRecord {
    pub org_id: OrgId,
    pub id: i64,
    pub kind: String,
    pub account_id: Option<AccountId>,
    pub uid: String,
    pub display_name: String,
    /// The login first, then the other addresses sorted.
    pub emails: Vec<String>,
    pub disabled: bool,
    pub fields: DirectoryFields,
    pub sort_given: String,
    pub sort_surname: String,
    pub indexed: bool,
    pub has_keys: bool,
    pub modseq: Seq,
    pub created_at: i64,
    pub updated_at: i64,
}

impl DirectoryEntryRecord {
    /// Listed, searchable and syncable: neither disabled nor hidden.
    pub fn visible(&self) -> bool {
        !self.disabled && !self.fields.hidden
    }

    /// `<account id>.vcf`, the CardDAV resource name.
    pub fn resource_name(&self) -> String {
        match &self.account_id {
            Some(id) => format!("{id}.vcf"),
            None => format!("g{}.vcf", self.id),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DirectorySort {
    #[default]
    Given,
    Surname,
}

/// One page of directory changes after a sync token.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryChangesPage {
    /// Visible entries created or changed, by ascending modseq.
    pub changed: Vec<DirectoryEntryRecord>,
    /// Resource names of entries that went away or are not visible.
    pub removed: Vec<String>,
    pub token: Seq,
    pub more: bool,
}

/// What the token job computed for one entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryIndexUpdate {
    pub org_id: OrgId,
    pub id: i64,
    /// The version that was indexed: a newer change leaves the entry
    /// unindexed.
    pub modseq: Seq,
    pub tokens: Vec<String>,
    pub sort_given: String,
    pub sort_surname: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryKeyRecord {
    pub n: i64,
    pub media_type: String,
    pub data: Vec<u8>,
    pub created_at: i64,
}

#[async_trait]
pub trait ContactStore: Send + Sync + 'static {
    // --- accounts, as contacts see them ----------------------------------
    async fn contact_account(&self, id: AccountId) -> ContactResult<Option<ContactAccount>>;
    async fn contact_account_by_address(
        &self,
        address: &str,
    ) -> ContactResult<Option<ContactAccount>>;
    /// Every address of the account, lowercase: the login first.
    async fn contact_account_addresses(&self, id: AccountId) -> ContactResult<Vec<String>>;
    /// The organization's name (today the domain it was created for).
    async fn org_name(&self, org: OrgId) -> ContactResult<Option<String>>;
    async fn contact_states(&self, account: AccountId) -> ContactResult<ContactStates>;

    // --- address books ---------------------------------------------------
    /// The owner's books: the default first, then by sort order and id.
    async fn books(&self, owner: AccountId) -> ContactResult<Vec<AddressBookRecord>>;
    async fn book(
        &self,
        owner: AccountId,
        id: AddressBookId,
    ) -> ContactResult<Option<AddressBookRecord>>;
    async fn book_by_slug(
        &self,
        owner: AccountId,
        slug: &str,
    ) -> ContactResult<Option<AddressBookRecord>>;
    /// `TooManyBooks`, `SlugTaken`. Logs an `address_book` change.
    async fn create_book(
        &self,
        owner: AccountId,
        new: NewAddressBook,
    ) -> ContactResult<AddressBookRecord>;
    /// Logs an `address_book` change and moves the book's modseq.
    async fn update_book(
        &self,
        owner: AccountId,
        id: AddressBookId,
        change: AddressBookUpdate,
    ) -> ContactResult<AddressBookRecord>;
    /// `DefaultBook`; `BookHasCards` unless `remove_cards`. Removes the
    /// cards (and their blob references), tombstones and shares with it;
    /// each sharee gets an `address_book_share` change.
    async fn destroy_book(
        &self,
        owner: AccountId,
        id: AddressBookId,
        remove_cards: bool,
    ) -> ContactResult<()>;
    async fn set_default_book(&self, owner: AccountId, id: AddressBookId) -> ContactResult<()>;

    // --- sharing ---------------------------------------------------------
    /// Every share of the owner's books, by book then grantee login.
    async fn book_shares_by_owner(&self, owner: AccountId) -> ContactResult<Vec<BookShareRecord>>;
    /// Books of other accounts shared with `grantee`, subscribed or not.
    async fn books_shared_with(&self, grantee: AccountId) -> ContactResult<Vec<SharedBook>>;
    /// Grants or changes a share. `TooManyShares`. Logs `address_book` in
    /// the owner's account and `address_book_share` in the grantee's.
    async fn share_book(
        &self,
        owner: AccountId,
        book: AddressBookId,
        grantee: AccountId,
        access: &str,
        now: i64,
    ) -> ContactResult<()>;
    /// Says whether there was a share. Logs like [`Self::share_book`].
    async fn unshare_book(
        &self,
        owner: AccountId,
        book: AddressBookId,
        grantee: AccountId,
    ) -> ContactResult<bool>;
    /// `NotFound` without a share. Logs `address_book` in the owner's
    /// account (and `address_book_share` in the sharee's when
    /// `is_subscribed` changes).
    async fn update_book_share_view(
        &self,
        owner: AccountId,
        book: AddressBookId,
        grantee: AccountId,
        change: BookShareViewUpdate,
    ) -> ContactResult<()>;

    // --- cards -----------------------------------------------------------
    /// Metadata of every card of a book, by resource name.
    async fn cards(
        &self,
        owner: AccountId,
        book: AddressBookId,
    ) -> ContactResult<Vec<CardMetaRecord>>;
    async fn card(&self, owner: AccountId, id: CardId) -> ContactResult<Option<CardRecord>>;
    /// The cards with these ids that exist, in no particular order.
    async fn cards_by_ids(
        &self,
        owner: AccountId,
        ids: &[CardId],
    ) -> ContactResult<Vec<CardRecord>>;
    async fn card_by_name(
        &self,
        owner: AccountId,
        book: AddressBookId,
        resource_name: &str,
    ) -> ContactResult<Option<CardRecord>>;
    /// The cards with these names that exist, in no particular order.
    async fn cards_by_names(
        &self,
        owner: AccountId,
        book: AddressBookId,
        names: &[String],
    ) -> ContactResult<Vec<CardRecord>>;
    /// Metadata of the cards with these UIDs that exist.
    async fn cards_by_uids(
        &self,
        owner: AccountId,
        uids: &[String],
    ) -> ContactResult<Vec<CardMetaRecord>>;
    /// Every address of these cards, `(card, address)` by card then
    /// position (the preferred address first).
    async fn card_emails(
        &self,
        owner: AccountId,
        ids: &[CardId],
    ) -> ContactResult<Vec<(CardId, String)>>;
    /// Metadata of the cards in `books` with this address (lowercase).
    async fn cards_with_email(
        &self,
        owner: AccountId,
        books: &[AddressBookId],
        address: &str,
    ) -> ContactResult<Vec<CardMetaRecord>>;
    /// Changes after `since` (0: everything), at most `limit` entries.
    async fn card_changes(
        &self,
        owner: AccountId,
        book: AddressBookId,
        since: Seq,
        limit: usize,
    ) -> ContactResult<CardChangesPage>;
    /// A sorted, filtered window of card ids.
    async fn query_cards(
        &self,
        owner: AccountId,
        query: &CardQueryRecord,
    ) -> ContactResult<CardQueryPage>;
    /// The first character of the sort key and how many cards have it, in
    /// sort order, over the cards in `books`.
    async fn card_initials(
        &self,
        owner: AccountId,
        books: &[AddressBookId],
        sort: CardSort,
    ) -> ContactResult<Vec<(String, u64)>>;
    /// Creates or replaces: indexes, takes blob references (dropping the
    /// old ones), logs and moves the book's modseq, in one transaction.
    /// `PreconditionFailed`, `UidConflict`, `UidChanged`, `TooManyCards`;
    /// `NotFound` for an unknown book.
    async fn put_card(
        &self,
        owner: AccountId,
        card: NewCard,
        expect: Expect,
    ) -> ContactResult<CardPutOutcome>;
    /// Deletes, drops its blob references and leaves a tombstone.
    /// `NotFound`, `PreconditionFailed`.
    async fn delete_card(
        &self,
        owner: AccountId,
        book: AddressBookId,
        resource_name: &str,
        expect: Expect,
        now: i64,
    ) -> ContactResult<CardMetaRecord>;
    /// Moves within the owner's account, keeping the card's id and UID; the
    /// source keeps a tombstone. `NotFound`, `PreconditionFailed`,
    /// `DestinationExists`, `TooManyCards`.
    #[allow(clippy::too_many_arguments)]
    async fn move_card(
        &self,
        owner: AccountId,
        from: AddressBookId,
        resource_name: &str,
        to: AddressBookId,
        new_name: &str,
        expect: Expect,
        now: i64,
    ) -> ContactResult<CardMetaRecord>;
    /// Makes this card the owner's me card (or none). Logs a change of the
    /// cards involved. `NotFound` for an unknown card.
    async fn set_me_card(&self, owner: AccountId, card: Option<CardId>) -> ContactResult<()>;
    async fn me_card(&self, owner: AccountId) -> ContactResult<Option<CardMetaRecord>>;

    // --- recent recipients (section 2.10) -------------------------------
    /// Records sends: inserts or counts up, keeps an existing name when the
    /// new one is `None`, and keeps at most [`MAX_RECENT`] rows.
    async fn record_recipients(
        &self,
        account: AccountId,
        recipients: &[(String, Option<String>)],
        now: i64,
    ) -> ContactResult<()>;
    /// Rows whose address or name (lowercase) starts with `prefix`, most
    /// recent first; every row for an empty prefix.
    async fn recent_recipients(
        &self,
        account: AccountId,
        prefix: &str,
        limit: usize,
    ) -> ContactResult<Vec<RecentRecord>>;
    /// The rows of these addresses (lowercase).
    async fn recent_by_addresses(
        &self,
        account: AccountId,
        addresses: &[String],
    ) -> ContactResult<Vec<RecentRecord>>;
    /// Deletes these rows, or all with `None`; returns how many.
    async fn forget_recent(
        &self,
        account: AccountId,
        addresses: Option<&[String]>,
    ) -> ContactResult<u64>;

    // --- the directory ---------------------------------------------------
    /// `(change_seq, tombstone_floor)`, or `None` without a directory.
    async fn directory_state(&self, org: OrgId) -> ContactResult<Option<(Seq, Seq)>>;
    /// Visible entries.
    async fn directory_count(&self, org: OrgId) -> ContactResult<u64>;
    /// The entries with these ids that exist (visible or not).
    async fn directory_entries(
        &self,
        org: OrgId,
        ids: &[i64],
    ) -> ContactResult<Vec<DirectoryEntryRecord>>;
    async fn directory_entry_by_uid(
        &self,
        org: OrgId,
        uid: &str,
    ) -> ContactResult<Option<DirectoryEntryRecord>>;
    async fn directory_entry_by_account(
        &self,
        account: AccountId,
    ) -> ContactResult<Option<DirectoryEntryRecord>>;
    /// Ids of visible entries where every prefix starts some token, at most
    /// `limit`.
    async fn directory_token_search(
        &self,
        org: OrgId,
        prefixes: &[String],
        limit: usize,
    ) -> ContactResult<Vec<i64>>;
    /// Ids of visible entries with this address (lowercase).
    async fn directory_by_email(&self, org: OrgId, address: &str) -> ContactResult<Vec<i64>>;
    /// A sorted window of visible entries, and how many there are.
    async fn directory_window(
        &self,
        org: OrgId,
        sort: DirectorySort,
        position: u64,
        limit: usize,
    ) -> ContactResult<(Vec<DirectoryEntryRecord>, u64)>;
    /// As [`Self::card_initials`], over visible entries.
    async fn directory_initials(
        &self,
        org: OrgId,
        sort: DirectorySort,
    ) -> ContactResult<Vec<(String, u64)>>;
    /// Changes after `since` (0: everything).
    async fn directory_changes(
        &self,
        org: OrgId,
        since: Seq,
        limit: usize,
    ) -> ContactResult<DirectoryChangesPage>;
    /// Entries whose tokens are out of date, at most `limit`.
    async fn unindexed_directory_entries(
        &self,
        limit: usize,
    ) -> ContactResult<Vec<DirectoryEntryRecord>>;
    /// Writes tokens and sort keys and marks the entries indexed, unless
    /// they changed since. Returns how many were written.
    async fn index_directory_entries(
        &self,
        updates: Vec<DirectoryIndexUpdate>,
    ) -> ContactResult<u64>;
    async fn directory_keys(
        &self,
        org: OrgId,
        entry: i64,
    ) -> ContactResult<Vec<DirectoryKeyRecord>>;
    /// Replaces the keys of the account's entry and moves its modseq.
    /// `TooManyKeys`, `KeyTooLarge`; `NotFound` without an entry.
    async fn set_directory_keys(
        &self,
        account: AccountId,
        keys: Vec<(String, Vec<u8>)>,
        now: i64,
    ) -> ContactResult<()>;

    // --- jobs ------------------------------------------------------------
    /// Deletes book and directory tombstones from before `before` and
    /// raises each floor to the highest modseq it removed; deletes recent
    /// recipients last used before `recent_before`.
    async fn purge_contacts(&self, before: i64, recent_before: i64) -> ContactResult<u64>;
}
