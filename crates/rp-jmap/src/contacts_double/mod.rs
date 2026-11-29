//! An in-memory double of the `rp-contacts` API of docs/contacts.md
//! section 3, for building the JMAP layer before package A's crate exists
//! (section 9.2, "Mocks"). Same names and shapes as the design; storage is
//! a mutex over vectors. It goes away when `rp-contacts` lands.

#![allow(dead_code)]

pub mod suggest;

use rp_core::{AccountId, OrgId, Seq, normalize_address};
use rp_mail::{Account, Mail};
use rp_vcard::{Binary, BinaryData, Card, Kind, Line, Version};
use std::sync::{Arc, Mutex};

pub use suggest::{Suggestion, SuggestionRef, SuggestionSource};

pub type AddressBookId = i64;
pub type CardId = i64;

pub const MAX_BOOKS: usize = 50;
pub const MAX_CARDS: usize = 50_000;
pub const MAX_IMPORT_SIZE: usize = 5 * 1024 * 1024;
pub const MAX_IMPORT_CARDS: usize = 5_000;
pub const MAX_KEY_ADDRESSES: usize = 100;

pub struct Actor<'a> {
    pub account: &'a Account,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Owner,
    Write,
    Read,
}

impl Access {
    pub fn can_write(self) -> bool {
        self != Access::Read
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareAccess {
    Read,
    Write,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    pub grantee: AccountId,
    pub login: String,
    pub display_name: String,
    pub access: ShareAccess,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BookView {
    pub owner: AccountId,
    pub id: AddressBookId,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub sort_order: u32,
    pub is_default: bool,
    pub is_subscribed: bool,
    pub access: Access,
    pub modseq: Seq,
    pub tombstone_floor: Seq,
    pub shares: Vec<Share>,
}

#[derive(Clone, Debug, Default)]
pub struct NewBook {
    pub name: String,
    pub description: Option<String>,
    pub sort_order: u32,
    pub slug: Option<String>,
}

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
    pub size: u64,
    pub created_at: i64,
    pub updated_at: i64,
    pub kind: Kind,
    pub display_name: String,
    pub primary_email: Option<String>,
    pub organization: Option<String>,
    pub has_photo: bool,
}

impl CardMeta {
    pub fn etag(&self) -> String {
        format!("\"{}-{}\"", self.id, self.modseq)
    }
}

#[derive(Clone, Debug)]
pub struct StoredCard {
    pub meta: CardMeta,
    pub card: Card,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Precondition {
    None,
    IfMatch(String),
    IfNoneMatch,
}

#[derive(Clone, Debug)]
pub struct PutResult {
    pub meta: CardMeta,
    pub created: bool,
    pub rewritten: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortBy {
    Given,
    Surname,
}

/// A card filter: the JMAP conditions of section 5.4.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardFilter {
    All,
    And(Vec<CardFilter>),
    Or(Vec<CardFilter>),
    Not(Box<CardFilter>),
    InBook(AddressBookId),
    Uid(String),
    HasMember(String),
    Kind(String),
    Text(String),
    Name(String),
    Organization(String),
    Email(String),
    Phone(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardSort {
    Given,
    Surname,
    Created,
    Updated,
}

#[derive(Clone, Debug)]
pub struct CardQuery {
    pub filter: CardFilter,
    pub sort: CardSort,
    pub ascending: bool,
    pub position: u64,
    pub limit: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QueryPage {
    pub ids: Vec<CardId>,
    pub total: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnDuplicate {
    Skip,
    Replace,
    Copy,
}

#[derive(Clone, Debug, Default)]
pub struct ImportReport {
    pub created: Vec<(usize, CardId)>,
    /// (index, uid, existing card)
    pub skipped: Vec<(usize, String, CardId)>,
    pub failed: Vec<(usize, ContactsError)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub name: Option<String>,
    pub email: String,
    pub card: Option<CardId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expansion {
    pub members: Vec<Member>,
    pub unresolved: u32,
}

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
        org: OrgId,
        entry: i64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundKey {
    pub source: KeySource,
    pub media_type: Option<String>,
    pub data: BinaryData,
    pub card_uid: String,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddressKeys {
    pub address: String,
    pub keys: Vec<FoundKey>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewDirectoryKey {
    pub media_type: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    UidConflict { existing: String },
    UidChanged,
    TooLarge,
    TooManyCards,
    TooManyBooks,
    TooManyShares,
    TooManyMembers,
    DefaultBook,
    BookHasCards,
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
    FilterTooBroad,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ContactsError {
    NotFound,
    Forbidden,
    PreconditionFailed,
    Refused(Refusal),
    Invalid(rp_vcard::VCardError),
    Store(String),
}

impl std::fmt::Display for ContactsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

pub type Result<T> = std::result::Result<T, ContactsError>;

impl From<rp_mail::MailError> for ContactsError {
    fn from(error: rp_mail::MailError) -> Self {
        ContactsError::Store(error.to_string())
    }
}

// --- directory --------------------------------------------------------------

pub enum View {
    Authenticated { org: OrgId, viewer: AccountId },
    PublicRestricted { org: OrgId },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Field {
    Name,
    GivenName,
    Surname,
    Email,
    Title,
    Department,
    Phone,
    Uid,
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Filter {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
    Equals(Field, String),
    Prefix(Field, String),
    Contains(Field, String),
    Present(Field),
    Text(String),
}

pub struct Query {
    pub filter: Filter,
    pub sort: SortBy,
    pub after: Option<(String, i64)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: i64,
    pub uid: String,
    pub account: Option<AccountId>,
    pub display_name: String,
    pub given_name: Option<String>,
    pub surname: Option<String>,
    pub emails: Vec<String>,
    pub title: Option<String>,
    pub department: Option<String>,
    pub work_phone: Option<String>,
    pub mobile_phone: Option<String>,
    pub has_keys: bool,
    pub modseq: Seq,
    pub updated_at: i64,
}

pub struct Page {
    pub entries: Vec<Entry>,
    pub next: Option<(String, i64)>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryKey {
    pub media_type: String,
    pub data: Vec<u8>,
}

#[derive(Clone)]
struct EntryRow {
    org: OrgId,
    entry: Entry,
    hidden: bool,
    disabled: bool,
    keys: Vec<DirectoryKey>,
}

#[derive(Clone)]
pub struct Directory {
    state: Arc<Mutex<State>>,
}

fn sort_key(e: &Entry, sort: SortBy) -> String {
    let given = e.given_name.clone().unwrap_or_default();
    let surname = e.surname.clone().unwrap_or_default();
    let key = match sort {
        SortBy::Given => format!("{given} {surname}"),
        SortBy::Surname => format!("{surname} {given}"),
    };
    let key = key.trim().to_owned();
    rp_vcard::fold(if key.is_empty() {
        &e.display_name
    } else {
        &key
    })
}

fn entry_words(e: &Entry) -> Vec<String> {
    let mut texts: Vec<&str> = vec![e.display_name.as_str()];
    for t in [&e.given_name, &e.surname, &e.title, &e.department]
        .into_iter()
        .flatten()
    {
        texts.push(t);
    }
    let mut tokens = rp_vcard::tokens(&texts);
    for email in &e.emails {
        tokens.push(email.clone());
        let local = email.split('@').next().unwrap_or("");
        tokens.push(local.to_owned());
        tokens.extend(local.split(['.', '_', '-', '+']).map(str::to_owned));
    }
    for p in [&e.work_phone, &e.mobile_phone].into_iter().flatten() {
        tokens.push(p.chars().filter(char::is_ascii_digit).collect());
    }
    tokens
}

fn text_matches(tokens: &[String], text: &str) -> bool {
    let words = rp_vcard::tokens(&[text]);
    !words.is_empty()
        && words
            .iter()
            .all(|w| tokens.iter().any(|t| t.starts_with(w.as_str())))
}

fn field_values(e: &Entry, field: &Field) -> Vec<String> {
    match field {
        Field::Name => vec![e.display_name.clone()],
        Field::GivenName => e.given_name.clone().into_iter().collect(),
        Field::Surname => e.surname.clone().into_iter().collect(),
        Field::Email => e.emails.clone(),
        Field::Title => e.title.clone().into_iter().collect(),
        Field::Department => e.department.clone().into_iter().collect(),
        Field::Phone => [&e.work_phone, &e.mobile_phone]
            .into_iter()
            .flatten()
            .cloned()
            .collect(),
        Field::Uid => vec![e.uid.clone()],
        Field::Any => entry_words(e),
    }
}

fn entry_matches(e: &Entry, filter: &Filter) -> bool {
    match filter {
        Filter::And(all) => all.iter().all(|f| entry_matches(e, f)),
        Filter::Or(any) => any.iter().any(|f| entry_matches(e, f)),
        Filter::Not(f) => !entry_matches(e, f),
        Filter::Equals(field, v) => field_values(e, field)
            .iter()
            .any(|x| x.eq_ignore_ascii_case(v)),
        Filter::Prefix(field, v) => {
            let v = rp_vcard::fold(v);
            field_values(e, field).iter().any(|x| {
                rp_vcard::tokens(&[x.as_str()])
                    .iter()
                    .any(|t| t.starts_with(&v))
                    || rp_vcard::fold(x).starts_with(&v)
            })
        }
        Filter::Contains(field, v) => {
            let v = rp_vcard::fold(v);
            field_values(e, field)
                .iter()
                .any(|x| rp_vcard::fold(x).contains(&v))
        }
        Filter::Present(field) => !field_values(e, field).is_empty(),
        Filter::Text(t) => text_matches(&entry_words(e), t),
    }
}

impl Directory {
    fn org(view: &View) -> OrgId {
        match view {
            View::Authenticated { org, .. } | View::PublicRestricted { org } => *org,
        }
    }

    fn visible(&self, view: &View) -> Vec<Entry> {
        let org = Self::org(view);
        let state = self.state.lock().unwrap();
        state
            .directory
            .iter()
            .filter(|r| r.org == org && !r.hidden && !r.disabled)
            .map(|r| r.entry.clone())
            .collect()
    }

    pub async fn search(&self, view: &View, query: &Query, limit: usize) -> Result<Page> {
        let mut found: Vec<Entry> = self
            .visible(view)
            .into_iter()
            .filter(|e| entry_matches(e, &query.filter))
            .collect();
        found.sort_by_key(|e| (sort_key(e, query.sort), e.id));
        let truncated = found.len() > limit;
        found.truncate(limit);
        Ok(Page {
            entries: found,
            next: None,
            truncated,
        })
    }

    pub async fn entry(&self, view: &View, id: i64) -> Result<Option<Entry>> {
        Ok(self.visible(view).into_iter().find(|e| e.id == id))
    }

    pub async fn entry_by_uid(&self, view: &View, uid: &str) -> Result<Option<Entry>> {
        Ok(self.visible(view).into_iter().find(|e| e.uid == uid))
    }

    pub async fn window(
        &self,
        view: &View,
        sort: SortBy,
        position: u64,
        limit: usize,
    ) -> Result<(Vec<Entry>, u64)> {
        let mut all = self.visible(view);
        all.sort_by_key(|e| (sort_key(e, sort), e.id));
        let total = all.len() as u64;
        Ok((
            all.into_iter()
                .skip(position as usize)
                .take(limit)
                .collect(),
            total,
        ))
    }

    pub async fn letters(&self, view: &View, sort: SortBy) -> Result<Vec<(String, u64)>> {
        let mut all = self.visible(view);
        all.sort_by_key(|e| (sort_key(e, sort), e.id));
        Ok(letters_of(all.iter().map(|e| sort_key(e, sort))))
    }

    pub async fn state(&self, org: OrgId) -> Result<(Seq, Seq)> {
        let state = self.state.lock().unwrap();
        Ok((state.directory_seq.get(&org).copied().unwrap_or(0), 0))
    }

    pub fn card(&self, entry: &Entry, keys: &[DirectoryKey], _version: Version) -> Card {
        let mut card = Card::new(Version::V3);
        card.set(Line::new("PRODID", "-//RustPost//Directory//EN"));
        card.set_uid(&entry.uid);
        card.push(Line::text_value("FN", &entry.display_name));
        let n = match (&entry.surname, &entry.given_name) {
            (None, None) => format!(";{};;;", rp_vcard::value::escape(&entry.display_name)),
            (s, g) => format!(
                "{};{};;;",
                rp_vcard::value::escape(s.as_deref().unwrap_or("")),
                rp_vcard::value::escape(g.as_deref().unwrap_or(""))
            ),
        };
        card.push(Line::new("N", n));
        for (i, email) in entry.emails.iter().enumerate() {
            let types = if i == 0 {
                "INTERNET,WORK,pref"
            } else {
                "INTERNET,WORK"
            };
            card.push(Line::new("EMAIL", email.clone()).with_param("TYPE", types));
        }
        if let Some(d) = &entry.department {
            card.push(Line::new(
                "ORG",
                format!("example.org;{}", rp_vcard::value::escape(d)),
            ));
        }
        if let Some(t) = &entry.title {
            card.push(Line::text_value("TITLE", t));
        }
        if let Some(p) = &entry.work_phone {
            card.push(Line::new("TEL", p.clone()).with_param("TYPE", "WORK,VOICE"));
        }
        if let Some(p) = &entry.mobile_phone {
            card.push(Line::new("TEL", p.clone()).with_param("TYPE", "CELL"));
        }
        for key in keys {
            use base64::Engine;
            let data = base64::engine::general_purpose::STANDARD.encode(&key.data);
            card.push(
                Line::new("KEY", data)
                    .with_param("ENCODING", "b")
                    .with_param("TYPE", "PGP-KEYS"),
            );
        }
        card.touch(entry.updated_at);
        card
    }

    pub async fn keys(&self, org: OrgId, entry: i64) -> Result<Vec<DirectoryKey>> {
        let state = self.state.lock().unwrap();
        Ok(state
            .directory
            .iter()
            .find(|r| r.org == org && r.entry.id == entry)
            .map(|r| r.keys.clone())
            .unwrap_or_default())
    }
}

/// First letters of sorted keys with the position of the first of each;
/// digits and symbols as `#`, first.
pub fn letters_of(keys: impl Iterator<Item = String>) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = Vec::new();
    for (position, key) in keys.enumerate() {
        let letter = match key.chars().next() {
            Some(c) if c.is_alphabetic() => c.to_uppercase().collect::<String>(),
            _ => "#".to_owned(),
        };
        if !out.iter().any(|(l, _)| *l == letter) {
            out.push((letter, position as u64));
        }
    }
    out
}

// --- the domain -------------------------------------------------------------

struct BookRow {
    owner: AccountId,
    id: AddressBookId,
    slug: String,
    name: String,
    description: Option<String>,
    sort_order: u32,
    is_default: bool,
    modseq: Seq,
}

struct ShareRow {
    owner: AccountId,
    book: AddressBookId,
    grantee: AccountId,
    access: ShareAccess,
    name: Option<String>,
    sort_order: u32,
    is_subscribed: bool,
}

#[derive(Clone)]
struct CardRow {
    meta: CardMeta,
    text: String,
}

#[derive(Clone)]
pub(crate) struct RecentRow {
    pub account: AccountId,
    pub address: String,
    pub name: Option<String>,
    pub send_count: i64,
    pub last_sent_at: i64,
}

#[derive(Default)]
struct State {
    seq: std::collections::HashMap<AccountId, Seq>,
    kinds: std::collections::HashMap<(AccountId, &'static str), Seq>,
    books: Vec<BookRow>,
    shares: Vec<ShareRow>,
    cards: Vec<CardRow>,
    recent: Vec<RecentRow>,
    directory: Vec<EntryRow>,
    directory_seq: std::collections::HashMap<OrgId, Seq>,
}

impl State {
    fn next(&mut self, account: AccountId) -> Seq {
        let seq = self.seq.entry(account).or_insert(1000);
        *seq += 1;
        *seq
    }

    fn log(&mut self, account: AccountId, kind: &'static str) -> Seq {
        let seq = self.next(account);
        self.kinds.insert((account, kind), seq);
        seq
    }
}

pub const KIND_BOOK: &str = "address_book";
pub const KIND_CARD: &str = "contact_card";
pub const KIND_SHARE: &str = "address_book_share";

#[derive(Clone)]
pub struct Contacts {
    mail: Mail,
    state: Arc<Mutex<State>>,
    directory: Directory,
}

fn now() -> i64 {
    crate::request::unix_now()
}

impl Contacts {
    pub fn new(mail: Mail) -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        Self {
            mail,
            directory: Directory {
                state: state.clone(),
            },
            state,
        }
    }

    pub fn directory(&self) -> &Directory {
        &self.directory
    }

    /// The JMAP state of one kind in one account.
    pub async fn state(&self, owner: AccountId, kind: &'static str) -> Result<Seq> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .kinds
            .get(&(owner, kind))
            .copied()
            .unwrap_or(0))
    }

    // --- test helpers standing in for package A's account upkeep ---------

    /// The default book and directory entry of an account.
    pub fn provision(&self, account: &Account) {
        let mut state = self.state.lock().unwrap();
        if state.books.iter().any(|b| b.owner == account.id) {
            return;
        }
        let id = state.log(account.id, KIND_BOOK);
        state.books.push(BookRow {
            owner: account.id,
            id,
            slug: "default".into(),
            name: "Contacts".into(),
            description: None,
            sort_order: 0,
            is_default: true,
            modseq: id,
        });
        let seq = state.directory_seq.entry(account.org_id).or_insert(0);
        *seq += 1;
        let seq = *seq;
        state.directory.push(EntryRow {
            org: account.org_id,
            entry: Entry {
                id: seq,
                uid: format!("urn:uuid:{}", account.id),
                account: Some(account.id),
                display_name: account.display_name.clone(),
                given_name: None,
                surname: None,
                emails: vec![account.login.clone()],
                title: None,
                department: None,
                work_phone: None,
                mobile_phone: None,
                has_keys: false,
                modseq: seq,
                updated_at: now(),
            },
            hidden: false,
            disabled: false,
            keys: Vec::new(),
        });
    }

    pub fn set_hidden(&self, account: AccountId, hidden: bool) {
        let mut state = self.state.lock().unwrap();
        let Some(org) = state
            .directory
            .iter()
            .find(|r| r.entry.account == Some(account))
            .map(|r| r.org)
        else {
            return;
        };
        let seq = state.directory_seq.entry(org).or_insert(0);
        *seq += 1;
        let seq = *seq;
        for row in &mut state.directory {
            if row.entry.account == Some(account) {
                row.hidden = hidden;
                row.entry.modseq = seq;
            }
        }
    }

    // --- books ------------------------------------------------------------

    fn view(&self, state: &State, actor: &Actor<'_>, book: &BookRow) -> Option<BookView> {
        let me = actor.account.id;
        let shares: Vec<&ShareRow> = state
            .shares
            .iter()
            .filter(|s| s.owner == book.owner && s.book == book.id)
            .collect();
        let (access, name, sort_order, is_subscribed) = if book.owner == me {
            (Access::Owner, book.name.clone(), book.sort_order, true)
        } else {
            let share = shares.iter().find(|s| s.grantee == me)?;
            (
                match share.access {
                    ShareAccess::Write => Access::Write,
                    ShareAccess::Read => Access::Read,
                },
                share.name.clone().unwrap_or_else(|| book.name.clone()),
                share.sort_order,
                share.is_subscribed,
            )
        };
        Some(BookView {
            owner: book.owner,
            id: book.id,
            slug: book.slug.clone(),
            name,
            description: book.description.clone(),
            sort_order,
            is_default: book.is_default && book.owner == me,
            is_subscribed,
            access,
            modseq: book.modseq,
            tombstone_floor: 0,
            shares: if access == Access::Owner {
                shares
                    .iter()
                    .map(|s| Share {
                        grantee: s.grantee,
                        login: String::new(),
                        display_name: String::new(),
                        access: s.access,
                    })
                    .collect()
            } else {
                Vec::new()
            },
        })
    }

    pub async fn books(&self, actor: &Actor<'_>) -> Result<Vec<BookView>> {
        let state = self.state.lock().unwrap();
        Ok(state
            .books
            .iter()
            .filter_map(|b| self.view(&state, actor, b))
            .collect())
    }

    pub async fn books_of(&self, actor: &Actor<'_>, owner: AccountId) -> Result<Vec<BookView>> {
        let mut books: Vec<BookView> = self
            .books(actor)
            .await?
            .into_iter()
            .filter(|b| b.owner == owner)
            .collect();
        books.sort_by_key(|b| (!b.is_default, b.sort_order, b.id));
        Ok(books)
    }

    pub async fn book(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: AddressBookId,
    ) -> Result<BookView> {
        self.books_of(actor, owner)
            .await?
            .into_iter()
            .find(|b| b.id == id)
            .ok_or(ContactsError::NotFound)
    }

    pub async fn create_book(&self, actor: &Actor<'_>, new: NewBook) -> Result<BookView> {
        if new.name.is_empty() || new.name.len() > 255 || new.name.chars().any(char::is_control) {
            return Err(ContactsError::Refused(Refusal::InvalidName));
        }
        let me = actor.account.id;
        let id = {
            let mut state = self.state.lock().unwrap();
            if state.books.iter().filter(|b| b.owner == me).count() >= MAX_BOOKS {
                return Err(ContactsError::Refused(Refusal::TooManyBooks));
            }
            let id = state.log(me, KIND_BOOK);
            state.books.push(BookRow {
                owner: me,
                id,
                slug: new.slug.unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
                name: new.name,
                description: new.description,
                sort_order: new.sort_order,
                is_default: false,
                modseq: id,
            });
            id
        };
        self.book(actor, me, id).await
    }

    pub async fn update_book(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: AddressBookId,
        change: BookChange,
    ) -> Result<BookView> {
        let view = self.book(actor, owner, id).await?;
        if let Some(Some(name)) = &change.name
            && (name.is_empty() || name.len() > 255 || name.chars().any(char::is_control))
        {
            return Err(ContactsError::Refused(Refusal::InvalidName));
        }
        {
            let mut state = self.state.lock().unwrap();
            let me = actor.account.id;
            if view.access == Access::Owner {
                if change.is_subscribed.is_some() {
                    return Err(ContactsError::Forbidden);
                }
                let book = state
                    .books
                    .iter_mut()
                    .find(|b| b.owner == owner && b.id == id)
                    .unwrap();
                if let Some(Some(name)) = change.name {
                    book.name = name;
                }
                if let Some(d) = change.description {
                    book.description = d;
                }
                if let Some(o) = change.sort_order {
                    book.sort_order = o;
                }
            } else {
                if change.description.is_some() {
                    return Err(ContactsError::Forbidden);
                }
                let share = state
                    .shares
                    .iter_mut()
                    .find(|s| s.owner == owner && s.book == id && s.grantee == me)
                    .unwrap();
                if let Some(n) = change.name {
                    share.name = n;
                }
                if let Some(o) = change.sort_order {
                    share.sort_order = o;
                }
                if let Some(s) = change.is_subscribed {
                    share.is_subscribed = s;
                }
                state.log(me, KIND_SHARE);
            }
            state.log(owner, KIND_BOOK);
        }
        self.book(actor, owner, id).await
    }

    pub async fn destroy_book(
        &self,
        actor: &Actor<'_>,
        id: AddressBookId,
        remove_cards: bool,
    ) -> Result<()> {
        let me = actor.account.id;
        let view = self.book(actor, me, id).await?;
        if view.is_default {
            return Err(ContactsError::Refused(Refusal::DefaultBook));
        }
        let mut state = self.state.lock().unwrap();
        let has = state
            .cards
            .iter()
            .any(|c| c.meta.owner == me && c.meta.book == id);
        if has && !remove_cards {
            return Err(ContactsError::Refused(Refusal::BookHasCards));
        }
        state
            .cards
            .retain(|c| !(c.meta.owner == me && c.meta.book == id));
        let grantees: Vec<AccountId> = state
            .shares
            .iter()
            .filter(|s| s.owner == me && s.book == id)
            .map(|s| s.grantee)
            .collect();
        state.shares.retain(|s| !(s.owner == me && s.book == id));
        for g in grantees {
            state.log(g, KIND_SHARE);
        }
        state.books.retain(|b| !(b.owner == me && b.id == id));
        state.log(me, KIND_BOOK);
        state.log(me, KIND_CARD);
        Ok(())
    }

    pub async fn set_default_book(&self, actor: &Actor<'_>, id: AddressBookId) -> Result<()> {
        let me = actor.account.id;
        self.book(actor, me, id).await?;
        let mut state = self.state.lock().unwrap();
        for b in state.books.iter_mut().filter(|b| b.owner == me) {
            b.is_default = b.id == id;
        }
        state.log(me, KIND_BOOK);
        Ok(())
    }

    pub async fn share(
        &self,
        actor: &Actor<'_>,
        id: AddressBookId,
        grantee: AccountId,
        access: ShareAccess,
    ) -> Result<()> {
        let me = actor.account.id;
        let view = self.book(actor, me, id).await?;
        if view.access != Access::Owner {
            return Err(ContactsError::Forbidden);
        }
        if grantee == me {
            return Err(ContactsError::Refused(Refusal::ShareWithSelf));
        }
        match self.mail.user(grantee).await? {
            Some(info) if !info.disabled => {}
            _ => return Err(ContactsError::Refused(Refusal::NotLocalUser)),
        }
        let mut state = self.state.lock().unwrap();
        match state
            .shares
            .iter_mut()
            .find(|s| s.owner == me && s.book == id && s.grantee == grantee)
        {
            Some(s) => s.access = access,
            None => state.shares.push(ShareRow {
                owner: me,
                book: id,
                grantee,
                access,
                name: None,
                sort_order: 0,
                is_subscribed: true,
            }),
        }
        state.log(me, KIND_BOOK);
        state.log(grantee, KIND_SHARE);
        Ok(())
    }

    pub async fn unshare(
        &self,
        actor: &Actor<'_>,
        id: AddressBookId,
        grantee: AccountId,
    ) -> Result<()> {
        let me = actor.account.id;
        self.book(actor, me, id).await?;
        let mut state = self.state.lock().unwrap();
        state
            .shares
            .retain(|s| !(s.owner == me && s.book == id && s.grantee == grantee));
        state.log(me, KIND_BOOK);
        state.log(grantee, KIND_SHARE);
        Ok(())
    }

    pub async fn sharers(&self, actor: &Actor<'_>) -> Result<Vec<Account>> {
        let owners: Vec<AccountId> = {
            let state = self.state.lock().unwrap();
            let mut owners: Vec<AccountId> = state
                .shares
                .iter()
                .filter(|s| s.grantee == actor.account.id)
                .map(|s| s.owner)
                .collect();
            owners.dedup();
            owners
        };
        let mut out = Vec::new();
        for owner in owners {
            if let Some(info) = self.mail.user(owner).await?
                && !out.iter().any(|a: &Account| a.id == owner)
            {
                out.push(info.account);
            }
        }
        Ok(out)
    }

    // --- cards ------------------------------------------------------------

    fn stored(row: &CardRow) -> StoredCard {
        StoredCard {
            meta: row.meta.clone(),
            card: rp_vcard::parse(&row.text, &rp_vcard::Limits::STORED).expect("stored card"),
        }
    }

    async fn readable(&self, actor: &Actor<'_>, owner: AccountId) -> Result<Vec<BookView>> {
        self.books_of(actor, owner).await
    }

    pub async fn card(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: CardId,
    ) -> Result<StoredCard> {
        let books = self.readable(actor, owner).await?;
        let state = self.state.lock().unwrap();
        state
            .cards
            .iter()
            .find(|c| {
                c.meta.owner == owner
                    && c.meta.id == id
                    && books.iter().any(|b| b.id == c.meta.book)
            })
            .map(Self::stored)
            .ok_or(ContactsError::NotFound)
    }

    pub async fn list(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
    ) -> Result<Vec<CardMeta>> {
        self.book(actor, owner, book).await?;
        let state = self.state.lock().unwrap();
        Ok(state
            .cards
            .iter()
            .filter(|c| c.meta.owner == owner && c.meta.book == book)
            .map(|c| c.meta.clone())
            .collect())
    }

    fn card_matches(card: &Card, meta: &CardMeta, filter: &CardFilter) -> bool {
        let index = card.index();
        match filter {
            CardFilter::All => true,
            CardFilter::And(all) => all.iter().all(|f| Self::card_matches(card, meta, f)),
            CardFilter::Or(any) => any.iter().any(|f| Self::card_matches(card, meta, f)),
            CardFilter::Not(f) => !Self::card_matches(card, meta, f),
            CardFilter::InBook(b) => meta.book == *b,
            CardFilter::Uid(u) => meta.uid == *u,
            CardFilter::HasMember(m) => card.members().iter().any(|x| x == m),
            CardFilter::Kind(k) => meta.kind.as_str() == k,
            CardFilter::Text(t) => {
                let tokens: Vec<String> = index
                    .tokens
                    .iter()
                    .map(|t| t.trim_start_matches(rp_vcard_start()).to_owned())
                    .collect();
                text_matches(&tokens, t)
            }
            CardFilter::Name(t) => {
                let name = card.name();
                let mut words = vec![meta.display_name.clone()];
                words.extend(name.components.iter().map(|c| c.value.clone()));
                let refs: Vec<&str> = words.iter().map(String::as_str).collect();
                text_matches(&rp_vcard::tokens(&refs), t)
            }
            CardFilter::Organization(t) => {
                let org = card.organization().map(|o| o.name).unwrap_or_default();
                text_matches(&rp_vcard::tokens(&[org.as_str()]), t)
            }
            CardFilter::Email(e) => {
                if e.contains('@') {
                    index.emails.iter().any(|x| x.eq_ignore_ascii_case(e))
                } else {
                    let e = e.to_lowercase();
                    index.emails.iter().any(|x| {
                        x.starts_with(&e)
                            || x.split(['@', '.', '_', '-', '+'])
                                .any(|p| p.starts_with(&e))
                    })
                }
            }
            CardFilter::Phone(p) => {
                let digits: String = p.chars().filter(char::is_ascii_digit).collect();
                card.phones().iter().any(|x| {
                    x.number
                        .chars()
                        .filter(char::is_ascii_digit)
                        .collect::<String>()
                        .starts_with(&digits)
                })
            }
        }
    }

    pub async fn query(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        query: &CardQuery,
    ) -> Result<QueryPage> {
        let books = self.readable(actor, owner).await?;
        let rows: Vec<CardRow> = {
            let state = self.state.lock().unwrap();
            state
                .cards
                .iter()
                .filter(|c| c.meta.owner == owner && books.iter().any(|b| b.id == c.meta.book))
                .cloned()
                .collect()
        };
        let mut found: Vec<(String, i64, CardId)> = Vec::new();
        for row in rows {
            let stored = Self::stored(&row);
            if !Self::card_matches(&stored.card, &stored.meta, &query.filter) {
                continue;
            }
            let index = stored.card.index();
            let key = match query.sort {
                CardSort::Given => (index.sort_given, 0),
                CardSort::Surname => (index.sort_surname, 0),
                CardSort::Created => (String::new(), stored.meta.created_at),
                CardSort::Updated => (String::new(), stored.meta.updated_at),
            };
            found.push((key.0, key.1, stored.meta.id));
        }
        found.sort();
        if !query.ascending {
            found.reverse();
        }
        let total = found.len() as u64;
        Ok(QueryPage {
            ids: found
                .into_iter()
                .skip(query.position as usize)
                .take(query.limit)
                .map(|f| f.2)
                .collect(),
            total,
        })
    }

    pub async fn letters(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        filter: &CardFilter,
        sort: SortBy,
    ) -> Result<(Vec<(String, u64)>, u64)> {
        let page = self
            .query(
                actor,
                owner,
                &CardQuery {
                    filter: filter.clone(),
                    sort: match sort {
                        SortBy::Given => CardSort::Given,
                        SortBy::Surname => CardSort::Surname,
                    },
                    ascending: true,
                    position: 0,
                    limit: usize::MAX,
                },
            )
            .await?;
        let mut keys = Vec::new();
        for id in &page.ids {
            let card = self.card(actor, owner, *id).await?;
            let index = card.card.index();
            keys.push(match sort {
                SortBy::Given => index.sort_given,
                SortBy::Surname => index.sort_surname,
            });
        }
        Ok((letters_of(keys.into_iter()), page.total))
    }

    fn meta_of(
        owner: AccountId,
        book: AddressBookId,
        id: CardId,
        name: &str,
        card: &Card,
        seq: Seq,
        created: i64,
    ) -> CardMeta {
        let index = card.index();
        CardMeta {
            owner,
            book,
            id,
            resource_name: name.to_owned(),
            uid: index
                .uid
                .clone()
                .unwrap_or_else(|| name.trim_end_matches(".vcf").to_owned()),
            version: card.version(),
            modseq: seq,
            size: card.to_text().len() as u64,
            created_at: created,
            updated_at: now(),
            kind: index.kind.clone(),
            display_name: index.display_name.clone(),
            primary_email: index.emails.first().cloned(),
            organization: index.organization.clone(),
            has_photo: index.has_photo,
        }
    }

    pub async fn put(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
        resource_name: &str,
        card: Card,
        precondition: Precondition,
    ) -> Result<PutResult> {
        let view = self.book(actor, owner, book).await?;
        if !view.access.can_write() {
            return Err(ContactsError::Forbidden);
        }
        card.validate_stored().map_err(ContactsError::Invalid)?;
        let text = card.to_text();
        if text.len() > rp_vcard::Limits::STORED.max_size {
            return Err(ContactsError::Refused(Refusal::TooLarge));
        }
        let mut state = self.state.lock().unwrap();
        let existing = state.cards.iter().position(|c| {
            c.meta.owner == owner && c.meta.book == book && c.meta.resource_name == resource_name
        });
        let uid = card
            .uid()
            .map(str::to_owned)
            .unwrap_or_else(|| resource_name.trim_end_matches(".vcf").to_owned());
        match (&precondition, existing) {
            (Precondition::IfNoneMatch, Some(_)) => return Err(ContactsError::PreconditionFailed),
            (Precondition::IfMatch(_), None) => return Err(ContactsError::PreconditionFailed),
            (Precondition::IfMatch(tag), Some(i)) if state.cards[i].meta.etag() != *tag => {
                return Err(ContactsError::PreconditionFailed);
            }
            _ => {}
        }
        if let Some(i) = existing
            && state.cards[i].meta.uid != uid
        {
            return Err(ContactsError::Refused(Refusal::UidChanged));
        }
        if let Some(other) = state.cards.iter().find(|c| {
            c.meta.owner == owner
                && c.meta.uid == uid
                && existing.map(|i| state.cards[i].meta.id) != Some(c.meta.id)
        }) {
            return Err(ContactsError::Refused(Refusal::UidConflict {
                existing: other.meta.id.to_string(),
            }));
        }
        if existing.is_none()
            && state
                .cards
                .iter()
                .filter(|c| c.meta.owner == owner && c.meta.book == book)
                .count()
                >= MAX_CARDS
        {
            return Err(ContactsError::Refused(Refusal::TooManyCards));
        }
        let seq = state.log(owner, KIND_CARD);
        let (id, created) = match existing {
            Some(i) => (state.cards[i].meta.id, state.cards[i].meta.created_at),
            None => (seq, now()),
        };
        let meta = Self::meta_of(owner, book, id, resource_name, &card, seq, created);
        let row = CardRow {
            meta: meta.clone(),
            text,
        };
        match existing {
            Some(i) => state.cards[i] = row,
            None => state.cards.push(row),
        }
        if let Some(b) = state
            .books
            .iter_mut()
            .find(|b| b.owner == owner && b.id == book)
        {
            b.modseq = seq;
        }
        Ok(PutResult {
            meta,
            created: existing.is_none(),
            rewritten: false,
        })
    }

    pub async fn create(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
        card: Card,
    ) -> Result<PutResult> {
        let uid = card.uid().unwrap_or("card").to_owned();
        let base: String = uid
            .trim_start_matches("urn:uuid:")
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || "._@-".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let mut name = format!("{base}.vcf");
        let mut n = 2;
        loop {
            let taken = {
                let state = self.state.lock().unwrap();
                state.cards.iter().any(|c| {
                    c.meta.owner == owner && c.meta.book == book && c.meta.resource_name == name
                })
            };
            if !taken {
                break;
            }
            name = format!("{base}-{n}.vcf");
            n += 1;
        }
        self.put(actor, owner, book, &name, card, Precondition::IfNoneMatch)
            .await
    }

    pub async fn delete(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
        resource_name: &str,
        _precondition: Precondition,
    ) -> Result<()> {
        let view = self.book(actor, owner, book).await?;
        if !view.access.can_write() {
            return Err(ContactsError::Forbidden);
        }
        let mut state = self.state.lock().unwrap();
        let before = state.cards.len();
        state.cards.retain(|c| {
            !(c.meta.owner == owner && c.meta.book == book && c.meta.resource_name == resource_name)
        });
        if state.cards.len() == before {
            return Err(ContactsError::NotFound);
        }
        state.log(owner, KIND_CARD);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn move_card(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        from: AddressBookId,
        resource_name: &str,
        to: AddressBookId,
        new_name: &str,
        _precondition: Precondition,
    ) -> Result<PutResult> {
        for b in [from, to] {
            if !self.book(actor, owner, b).await?.access.can_write() {
                return Err(ContactsError::Forbidden);
            }
        }
        let mut state = self.state.lock().unwrap();
        let seq = state.log(owner, KIND_CARD);
        let row = state
            .cards
            .iter_mut()
            .find(|c| {
                c.meta.owner == owner
                    && c.meta.book == from
                    && c.meta.resource_name == resource_name
            })
            .ok_or(ContactsError::NotFound)?;
        row.meta.book = to;
        row.meta.resource_name = new_name.to_owned();
        row.meta.modseq = seq;
        Ok(PutResult {
            meta: row.meta.clone(),
            created: false,
            rewritten: false,
        })
    }

    pub async fn import(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
        file: &[u8],
        on_duplicate: OnDuplicate,
    ) -> Result<ImportReport> {
        let view = self.book(actor, owner, book).await?;
        if !view.access.can_write() {
            return Err(ContactsError::Forbidden);
        }
        if file.len() > MAX_IMPORT_SIZE {
            return Err(ContactsError::Refused(Refusal::TooLarge));
        }
        let cards = rp_vcard::parse_many(file, &rp_vcard::Limits::STORED, MAX_IMPORT_CARDS)
            .map_err(|e| match e {
                rp_vcard::VCardError::TooManyCards => ContactsError::Refused(Refusal::TooLarge),
                other => ContactsError::Invalid(other),
            })?;
        let mut report = ImportReport::default();
        for (index, parsed) in cards.into_iter().enumerate() {
            let mut card = match parsed {
                Ok(card) => card,
                Err(e) => {
                    report.failed.push((index, ContactsError::Invalid(e)));
                    continue;
                }
            };
            if card.uid().is_none() {
                card.set_uid(&format!("urn:uuid:{}", uuid::Uuid::new_v4()));
            }
            let uid = card.uid().unwrap_or_default().to_owned();
            let existing = {
                let state = self.state.lock().unwrap();
                state
                    .cards
                    .iter()
                    .find(|c| c.meta.owner == owner && c.meta.uid == uid)
                    .map(|c| c.meta.clone())
            };
            let result = match (existing, on_duplicate) {
                (None, _) => self.create(actor, owner, book, card).await,
                (Some(old), OnDuplicate::Skip) => {
                    report.skipped.push((index, uid, old.id));
                    continue;
                }
                (Some(old), OnDuplicate::Replace) if old.book == book => {
                    self.put(
                        actor,
                        owner,
                        book,
                        &old.resource_name,
                        card,
                        Precondition::None,
                    )
                    .await
                }
                (Some(old), OnDuplicate::Replace) => {
                    report.skipped.push((index, uid, old.id));
                    continue;
                }
                (Some(_), OnDuplicate::Copy) => {
                    card.set_uid(&format!("urn:uuid:{}", uuid::Uuid::new_v4()));
                    self.create(actor, owner, book, card).await
                }
            };
            match result {
                Ok(put) => report.created.push((index, put.meta.id)),
                Err(e) => report.failed.push((index, e)),
            }
        }
        Ok(report)
    }

    pub async fn export(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
    ) -> Result<Vec<u8>> {
        self.book(actor, owner, book).await?;
        let state = self.state.lock().unwrap();
        Ok(state
            .cards
            .iter()
            .filter(|c| c.meta.owner == owner && c.meta.book == book)
            .map(|c| c.text.clone())
            .collect::<String>()
            .into_bytes())
    }

    pub async fn expand_group(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: CardId,
    ) -> Result<Expansion> {
        let group = self.card(actor, owner, id).await?;
        if group.card.kind() != Kind::Group {
            return Err(ContactsError::Refused(Refusal::NotAGroup));
        }
        let books = self.readable(actor, owner).await?;
        let rows: Vec<CardRow> = {
            let state = self.state.lock().unwrap();
            state
                .cards
                .iter()
                .filter(|c| c.meta.owner == owner && books.iter().any(|b| b.id == c.meta.book))
                .cloned()
                .collect()
        };
        let mut out = Expansion {
            members: Vec::new(),
            unresolved: 0,
        };
        for member in group.card.members() {
            if let Some(address) = member.strip_prefix("mailto:") {
                out.members.push(Member {
                    name: None,
                    email: normalize_address(address),
                    card: None,
                });
                continue;
            }
            let bare = member.strip_prefix("urn:uuid:").unwrap_or(&member);
            let mut candidates: Vec<&CardRow> = rows
                .iter()
                .filter(|c| c.meta.uid == member || c.meta.uid == bare)
                .collect();
            candidates.sort_by_key(|c| c.meta.book != group.meta.book);
            match candidates.first() {
                Some(c) if c.meta.kind != Kind::Group && c.meta.primary_email.is_some() => {
                    out.members.push(Member {
                        name: Some(c.meta.display_name.clone()),
                        email: c.meta.primary_email.clone().unwrap_or_default(),
                        card: Some(c.meta.id),
                    })
                }
                _ => out.unresolved += 1,
            }
        }
        Ok(out)
    }

    // --- compose ----------------------------------------------------------

    pub async fn forget_recent(&self, actor: &Actor<'_>, address: Option<&str>) -> Result<u64> {
        let mut state = self.state.lock().unwrap();
        let before = state.recent.len();
        let me = actor.account.id;
        state.recent.retain(|r| {
            r.account != me || address.is_some_and(|a| normalize_address(a) != r.address)
        });
        Ok((before - state.recent.len()) as u64)
    }

    pub fn record_recent(&self, account: AccountId, address: &str, name: Option<&str>) {
        let mut state = self.state.lock().unwrap();
        let address = normalize_address(address);
        match state
            .recent
            .iter_mut()
            .find(|r| r.account == account && r.address == address)
        {
            Some(r) => {
                r.send_count += 1;
                r.last_sent_at = now();
                if name.is_some() {
                    r.name = name.map(str::to_owned);
                }
            }
            None => state.recent.push(RecentRow {
                account,
                address,
                name: name.map(str::to_owned),
                send_count: 1,
                last_sent_at: now(),
            }),
        }
    }

    pub(crate) fn recent_rows(&self, account: AccountId) -> Vec<RecentRow> {
        self.state
            .lock()
            .unwrap()
            .recent
            .iter()
            .filter(|r| r.account == account)
            .cloned()
            .collect()
    }

    // --- seams ------------------------------------------------------------

    pub async fn keys_for(
        &self,
        actor: &Actor<'_>,
        addresses: &[String],
    ) -> Result<Vec<AddressKeys>> {
        let me = actor.account.id;
        let books = self.books(actor).await?;
        let rows: Vec<CardRow> = {
            let state = self.state.lock().unwrap();
            state
                .cards
                .iter()
                .filter(|c| {
                    books.iter().any(|b| {
                        b.owner == c.meta.owner
                            && b.id == c.meta.book
                            && (b.owner == me || b.is_subscribed)
                    })
                })
                .cloned()
                .collect()
        };
        let view = View::Authenticated {
            org: actor.account.org_id,
            viewer: me,
        };
        let mut out = Vec::new();
        for address in addresses {
            let address = normalize_address(address);
            let mut keys = Vec::new();
            for row in &rows {
                let stored = Self::stored(row);
                if !stored.card.index().emails.contains(&address) {
                    continue;
                }
                for key in stored.card.keys() {
                    keys.push(FoundKey {
                        source: if row.meta.owner == me {
                            KeySource::Personal {
                                book: row.meta.book,
                                card: row.meta.id,
                            }
                        } else {
                            KeySource::Shared {
                                owner: row.meta.owner,
                                book: row.meta.book,
                                card: row.meta.id,
                            }
                        },
                        media_type: key.media_type,
                        data: key.data,
                        card_uid: row.meta.uid.clone(),
                        updated_at: row.meta.updated_at,
                    });
                }
            }
            for entry in self.directory.visible(&view) {
                if entry.emails.contains(&address) {
                    for key in self.directory.keys(actor.account.org_id, entry.id).await? {
                        keys.push(FoundKey {
                            source: KeySource::Directory {
                                org: actor.account.org_id,
                                entry: entry.id,
                            },
                            media_type: Some(key.media_type),
                            data: BinaryData::Inline(key.data),
                            card_uid: entry.uid.clone(),
                            updated_at: entry.updated_at,
                        });
                    }
                }
            }
            out.push(AddressKeys { address, keys });
        }
        Ok(out)
    }

    pub async fn publish_directory_keys(
        &self,
        actor: &Actor<'_>,
        keys: Vec<NewDirectoryKey>,
    ) -> Result<()> {
        let mut state = self.state.lock().unwrap();
        for row in &mut state.directory {
            if row.entry.account == Some(actor.account.id) {
                row.keys = keys
                    .iter()
                    .map(|k| DirectoryKey {
                        media_type: k.media_type.clone(),
                        data: k.data.clone(),
                    })
                    .collect();
                row.entry.has_keys = !row.keys.is_empty();
            }
        }
        Ok(())
    }
}

fn rp_vcard_start() -> char {
    '\u{1}'
}

#[allow(unused)]
fn _unused(_: Binary) {}
