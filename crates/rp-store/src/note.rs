//! Notes: what an assistant writes for the user over MCP, in the notes
//! folder (docs/virtual-folders.md). A trait of its own, as the OAuth half
//! is: only `rp-mail` calls it.
//!
//! The rules every store keeps, under any interleaving with the mail
//! trait's changes and the OAuth trait's (docs/virtual-folders.md 2):
//!
//! 1. The notes folder holds only notes: every message in it has a note
//!    record. A new message gets there only through
//!    [`NoteStore::write_note`]; a note the user moved out may come back.
//! 2. An account has at most one notes folder, and it has no children. It
//!    cannot be renamed or moved, and no mailbox can be made or moved
//!    under it.
//! 3. A note's attribution (client, grant, kind, about, sources) is the one
//!    `write_note` recorded and never changes.
//! 4. For one account, client and key at most one note holds that key.
//!    Writing with a key replaces the note holding it: its message is
//!    destroyed if the notes folder is its only mailbox; otherwise the user
//!    put it somewhere too, and it keeps its message and loses the key.
//! 5. A `write_note` that would commit after its grant was deleted writes
//!    nothing. So once [`NoteStore::delete_grant_with_notes`] returns, no
//!    note its client wrote before is left in the folder, and none of that
//!    grant appears later.
//! 6. Removing a client's notes takes each of them out of the notes
//!    folder: a note only there is destroyed, one the user also filed
//!    elsewhere stays there. Nothing else changes.

use crate::{Mailbox, OauthGrant, Result};
use async_trait::async_trait;
use rp_core::{AccountId, BlobHash, EmailId, MailboxId, OrgId};

/// `mailbox.role` of the notes folder. Not a JMAP role: RFC 8621 allows
/// only registered ones, so JMAP shows it as `isNotes`.
pub const NOTES_ROLE: &str = "notes";

/// The kinds of note, and the keyword each one carries.
pub const NOTE_KINDS: [(&str, &str); 4] = [
    ("brief", "$brief"),
    ("summary", "$summary"),
    ("note", "$note"),
    ("tasks", "$tasks"),
];

/// The keyword of a kind, if it is one.
pub fn note_keyword(kind: &str) -> Option<&'static str> {
    NOTE_KINDS
        .iter()
        .find(|(name, _)| *name == kind)
        .map(|(_, keyword)| *keyword)
}

/// Links a note may carry: messages it is about, and messages it drew on.
pub const MAX_NOTE_ABOUT: usize = 20;
pub const MAX_NOTE_SOURCES: usize = 100;

/// A note to store: the message, already in the blob store, and what the
/// message alone does not say.
#[derive(Clone, Debug)]
pub struct NewNote {
    pub org_id: OrgId,
    pub account_id: AccountId,
    /// The grant the call runs under. Gone: nothing is written (rule 5).
    pub grant_id: String,
    pub client_id: String,
    /// As shown when the note was written.
    pub client_name: String,
    /// One of [`NOTE_KINDS`].
    pub kind: String,
    pub key: Option<String>,
    pub about: Vec<EmailId>,
    pub sources: Vec<EmailId>,
    /// The name the folder gets if it has to be made; taken, the first free
    /// of `"<name> 2"`, `"<name> 3"`, ...
    pub folder_name: String,
    pub blob_hash: BlobHash,
    pub size: u64,
    pub internal_date: i64,
    /// As [`crate::NewEmail::meta`].
    pub meta: String,
    pub created_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoteWritten {
    Written {
        email_id: EmailId,
        mailbox_id: MailboxId,
        /// The note this one replaced and destroyed (rule 4). A note that
        /// kept its message and only lost the key is not named.
        replaced: Option<EmailId>,
    },
    /// The grant was deleted: nothing was written.
    GrantGone,
    /// Ids in `about` or `sources` that are no email of the account:
    /// nothing was written.
    UnknownEmails(Vec<EmailId>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteRecord {
    pub email_id: EmailId,
    pub kind: String,
    pub client_id: String,
    pub client_name: String,
    pub grant_id: String,
    pub key: Option<String>,
    /// Only the ids that are still emails of the account.
    pub about: Vec<EmailId>,
    pub sources: Vec<EmailId>,
    pub created_at: i64,
    /// Whether the message is in the notes folder.
    pub in_folder: bool,
}

/// Which notes to list, newest first (`created_at`, then id).
#[derive(Clone, Debug, Default)]
pub struct NoteQuery {
    pub ids: Option<Vec<EmailId>>,
    pub client_id: Option<String>,
    pub kind: Option<String>,
    /// Notes whose `about` holds this email.
    pub about: Option<EmailId>,
    pub in_folder: Option<bool>,
    pub position: u64,
    /// `None`: all of them.
    pub limit: Option<u64>,
}

/// What [`NoteStore::delete_grant_with_notes`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRemoved {
    /// The grant deleted; `None` if the account had no such grant (any
    /// more).
    pub grant: Option<OauthGrant>,
    /// The notes taken out of the folder (rule 6).
    pub notes: Vec<EmailId>,
}

/// A client's notes in the notes folder, under the name of its newest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoteClient {
    pub client_id: String,
    pub client_name: String,
    pub notes: u64,
}

#[async_trait]
pub trait NoteStore: Send + Sync + 'static {
    /// Writes the note in one transaction, under the account's lock: the
    /// grant is checked (rule 5), the folder made if there is none, the
    /// note holding `key` replaced (rule 4), the message appended with the
    /// kind's keyword and the record stored.
    async fn write_note(&self, note: NewNote) -> Result<NoteWritten>;
    /// Which of `ids` are no emails of the account, for a caller to refuse
    /// a note before it stores the message; `write_note` checks again.
    async fn unknown_emails(&self, account: AccountId, ids: Vec<EmailId>) -> Result<Vec<EmailId>>;
    /// The account's notes that match, and how many match in all.
    async fn list_notes(
        &self,
        account: AccountId,
        query: NoteQuery,
    ) -> Result<(Vec<NoteRecord>, u64)>;
    /// The account's notes folder, if it has one.
    async fn notes_folder(&self, account: AccountId) -> Result<Option<Mailbox>>;
    /// The clients with notes in the notes folder, and how many.
    async fn note_authors(&self, account: AccountId) -> Result<Vec<NoteClient>>;
    /// Deletes the account's grant `grant` and takes `client`'s notes out
    /// of the notes folder (rule 6), in one transaction. The client is the
    /// caller's to name, so its notes go also when the grant went first
    /// some other way (it expired, the app revoked it).
    async fn delete_grant_with_notes(
        &self,
        account: AccountId,
        grant: &str,
        client: &str,
    ) -> Result<GrantRemoved>;
    /// Takes `client`'s notes out of the notes folder (rule 6), whether or
    /// not it has a grant left, and returns them.
    async fn remove_client_notes(&self, account: AccountId, client: &str) -> Result<Vec<EmailId>>;
}
