//! Cards: reading, writing, imports, exports, the me card, groups, queries
//! and the letter index (docs/contacts.md 2.4–2.9, 3.2).

use crate::access::Operation;
use crate::{
    Access, AccountId, Actor, AddressBookId, BookView, CardFilter, CardId, CardMeta, CardQuery,
    Contacts, ContactsError, Expansion, ImportReport, Kind, Member, OnDuplicate, Precondition,
    PutResult, QueryPage, Refusal, Result, Skipped, SortBy, StoredCard, SyncPage, unix_now,
};
use rp_core::BlobHash;
use rp_store::contacts::{
    CardFilter as StoreFilter, CardQueryRecord, CardRecord, CardSort, Expect, NewCard, NewCardBlob,
};
use rp_vcard::{BLOB_THRESHOLD, Card, Limits};
use std::sync::Arc;

/// Token marks for the field-restricted filters (`name`, `organization`,
/// `phone`), next to `rp_vcard::START` for start tokens.
pub(crate) const NAME_MARK: char = '\u{2}';
pub(crate) const ORG_MARK: char = '\u{3}';
pub(crate) const PHONE_MARK: char = '\u{4}';

/// A resource name: 1 to 255 octets, no `/` and no control characters.
pub fn valid_resource_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.contains('/')
        && !name.chars().any(char::is_control)
        && name != "."
        && name != ".."
}

/// The UID of a card without one: its resource name without `.vcf`
/// (docs/contacts.md 2.4).
pub fn derived_uid(resource_name: &str) -> String {
    resource_name
        .strip_suffix(".vcf")
        .filter(|s| !s.is_empty())
        .unwrap_or(resource_name)
        .to_owned()
}

/// The resource name of a card created through JMAP: the UID without
/// `urn:uuid:`, characters outside `[A-Za-z0-9._@-]` as `_`.
pub fn resource_name_for(uid: &str, attempt: u32) -> String {
    let base: String = uid
        .strip_prefix("urn:uuid:")
        .unwrap_or(uid)
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(200)
        .collect();
    let base = if base.is_empty() { "card".into() } else { base };
    if attempt <= 1 {
        format!("{base}.vcf")
    } else {
        format!("{base}-{attempt}.vcf")
    }
}

/// `"<id>-<modseq>"` (quotes and a weak `W/` prefix tolerated).
pub(crate) fn parse_etag(etag: &str) -> Option<(CardId, i64)> {
    let etag = etag.trim();
    let etag = etag.strip_prefix("W/").unwrap_or(etag);
    let inner = etag.strip_prefix('"')?.strip_suffix('"')?;
    let (id, modseq) = inner.split_once('-')?;
    Some((id.parse().ok()?, modseq.parse().ok()?))
}

/// The tokens stored for a card: `rp-vcard`'s, plus marked copies for the
/// field-restricted filters.
pub(crate) fn card_tokens(card: &Card, index: &rp_vcard::CardIndex) -> Vec<String> {
    let mut tokens = index.tokens.clone();
    let name = card.name();
    let mut names: Vec<&str> = vec![index.display_name.as_str()];
    names.extend(name.components.iter().map(|c| c.value.as_str()));
    for word in rp_vcard::tokens(&names) {
        tokens.push(format!("{NAME_MARK}{word}"));
    }
    if let Some(org) = card.organization() {
        let mut parts = vec![org.name.as_str()];
        parts.extend(org.units.iter().map(String::as_str));
        for word in rp_vcard::tokens(&parts) {
            tokens.push(format!("{ORG_MARK}{word}"));
        }
    }
    for phone in card.phones() {
        let digits: String = phone.number.chars().filter(char::is_ascii_digit).collect();
        if !digits.is_empty() {
            tokens.push(format!("{PHONE_MARK}{digits}"));
        }
    }
    tokens.sort();
    tokens.dedup();
    tokens
}

fn store_filter(filter: &CardFilter) -> StoreFilter {
    let marked = |mark: char, text: &str| {
        StoreFilter::Tokens(
            rp_vcard::tokens(&[text])
                .into_iter()
                .map(|w| format!("{mark}{w}"))
                .collect(),
        )
    };
    match filter {
        CardFilter::And(list) => StoreFilter::All(list.iter().map(store_filter).collect()),
        CardFilter::Or(list) => StoreFilter::Any(list.iter().map(store_filter).collect()),
        CardFilter::Not(inner) => StoreFilter::Not(Box::new(store_filter(inner))),
        CardFilter::InBook(id) => StoreFilter::InBook(*id),
        CardFilter::Uid(uid) => StoreFilter::Uid(uid.clone()),
        CardFilter::HasMember(m) => StoreFilter::HasMember(m.clone()),
        CardFilter::Kind(k) => StoreFilter::Kind(k.to_ascii_lowercase()),
        CardFilter::Text(text) => {
            let terms = rp_vcard::query_terms(text);
            if terms.is_empty() {
                StoreFilter::Any(Vec::new())
            } else {
                StoreFilter::Tokens(terms)
            }
        }
        CardFilter::Name(text) => marked(NAME_MARK, text),
        CardFilter::Organization(text) => marked(ORG_MARK, text),
        CardFilter::Email(text) => {
            let text = text.trim().to_lowercase();
            if text.contains('@') {
                StoreFilter::Email(text)
            } else {
                StoreFilter::EmailPrefix(text)
            }
        }
        CardFilter::Phone(text) => {
            let digits: String = text.chars().filter(char::is_ascii_digit).collect();
            StoreFilter::Tokens(vec![format!("{PHONE_MARK}{digits}")])
        }
    }
}

/// `letter` of a sort key's first character: uppercase, `#` for digits
/// and symbols.
pub(crate) fn letter_of(initial: &str) -> String {
    match initial.chars().next() {
        Some(c) if c.is_alphabetic() => c.to_uppercase().collect(),
        _ => "#".into(),
    }
}

/// Initials with counts, in sort order, to letters with the position of
/// their first card: `#` first, then the others in sort order.
pub(crate) fn letters_from(initials: Vec<(String, u64)>) -> Vec<(String, u64)> {
    let mut out: Vec<(String, u64)> = Vec::new();
    let mut position = 0u64;
    for (initial, count) in initials {
        let letter = letter_of(&initial);
        if !out.iter().any(|(l, _)| *l == letter) {
            out.push((letter, position));
        }
        position += count;
    }
    out.sort_by_key(|(l, p)| (l != "#", *p));
    out
}

impl Contacts {
    /// The organization of an owner (for its blobs).
    async fn org_of(&self, owner: AccountId) -> Result<rp_core::OrgId> {
        Ok(self
            .store
            .contact_account(owner)
            .await?
            .ok_or(ContactsError::NotFound)?
            .account
            .org_id)
    }

    /// Expands a stored record into a card.
    async fn load(&self, owner: AccountId, record: CardRecord) -> Result<StoredCard> {
        let text = if record.blobs.is_empty() {
            record.vcard
        } else {
            let org = self.org_of(owner).await?;
            let mut blobs = Vec::with_capacity(record.blobs.len());
            for hash in &record.blobs {
                blobs.push(self.blobs.get(org, hash).await?);
            }
            Card::expand_binaries(&record.vcard, &blobs)
        };
        let limits = Limits {
            max_size: usize::MAX,
            max_lines: usize::MAX,
            max_members: usize::MAX,
        };
        let card = rp_vcard::parse(&text, &limits).map_err(|e| {
            ContactsError::Store(rp_store::StoreError::Backend(format!(
                "stored card {} does not parse: {e}",
                record.meta.id
            )))
        })?;
        Ok(StoredCard {
            meta: CardMeta::from_record(owner, record.meta),
            card,
        })
    }

    /// The book of a card the actor may read.
    async fn readable_card(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        record: Option<CardRecord>,
    ) -> Result<StoredCard> {
        let record = record.ok_or(ContactsError::NotFound)?;
        self.checked(actor, owner, record.meta.book_id, Operation::Read)
            .await?;
        self.load(owner, record).await
    }

    pub async fn card(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: CardId,
    ) -> Result<StoredCard> {
        let record = self.store.card(owner, id).await?;
        self.readable_card(actor, owner, record).await
    }

    /// Several cards by id; ids the actor cannot read are left out.
    pub async fn cards(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        ids: &[CardId],
    ) -> Result<Vec<StoredCard>> {
        let readable: Vec<AddressBookId> = self
            .books_of(actor, owner)
            .await?
            .into_iter()
            .map(|b| b.id)
            .collect();
        let mut out = Vec::new();
        for record in self.store.cards_by_ids(owner, ids).await? {
            if readable.contains(&record.meta.book_id) {
                out.push(self.load(owner, record).await?);
            }
        }
        Ok(out)
    }

    pub async fn card_by_name(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
        resource_name: &str,
    ) -> Result<StoredCard> {
        self.checked(actor, owner, book, Operation::Read).await?;
        let record = self
            .store
            .card_by_name(owner, book, resource_name)
            .await?
            .ok_or(ContactsError::NotFound)?;
        self.load(owner, record).await
    }

    /// The cards with these names that exist, in no particular order.
    pub async fn cards_by_names(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
        names: &[String],
    ) -> Result<Vec<StoredCard>> {
        self.checked(actor, owner, book, Operation::Read).await?;
        let mut out = Vec::new();
        for record in self.store.cards_by_names(owner, book, names).await? {
            out.push(self.load(owner, record).await?);
        }
        Ok(out)
    }

    /// Metadata of every card, for PROPFIND and full sync.
    pub async fn list(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
    ) -> Result<Vec<CardMeta>> {
        self.checked(actor, owner, book, Operation::Read).await?;
        Ok(self
            .store
            .cards(owner, book)
            .await?
            .into_iter()
            .map(|r| CardMeta::from_record(owner, r))
            .collect())
    }

    /// Changes after `since` (None: everything), for sync-collection.
    pub async fn changes(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
        since: Option<i64>,
        limit: usize,
    ) -> Result<SyncPage> {
        self.checked(actor, owner, book, Operation::Read).await?;
        let page = self
            .store
            .card_changes(owner, book, since.unwrap_or(0), limit)
            .await?;
        Ok(SyncPage {
            changed: page
                .changed
                .into_iter()
                .map(|r| CardMeta::from_record(owner, r))
                .collect(),
            removed: page.removed,
            token: page.token,
            more: page.more,
        })
    }

    /// Sorted, filtered window (JMAP query; the People list). Only books
    /// the actor can read are searched.
    pub async fn query(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        query: &CardQuery,
    ) -> Result<QueryPage> {
        let books: Vec<StoreFilter> = self
            .books_of(actor, owner)
            .await?
            .into_iter()
            .map(|b| StoreFilter::InBook(b.id))
            .collect();
        if books.is_empty() && owner != actor.account.id {
            return Err(ContactsError::NotFound);
        }
        let mut all = vec![StoreFilter::Any(books)];
        if let Some(filter) = &query.filter {
            all.push(store_filter(filter));
        }
        let page = self
            .store
            .query_cards(
                owner,
                &CardQueryRecord {
                    filter: StoreFilter::All(all),
                    sort: match query.sort {
                        SortBy::Given => CardSort::Given,
                        SortBy::Surname => CardSort::Surname,
                        SortBy::Created => CardSort::Created,
                        SortBy::Updated => CardSort::Updated,
                    },
                    ascending: query.ascending,
                    position: query.position,
                    limit: query.limit.min(500) as u64,
                    calculate_total: query.calculate_total,
                },
            )
            .await?;
        Ok(QueryPage {
            ids: page.ids,
            position: query.position,
            total: page.total,
        })
    }

    /// First letters of the sort key with the position of the first card
    /// for each, over the books given that the actor can read
    /// (ContactIndex/get).
    pub async fn letters(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        books: &[AddressBookId],
        sort: SortBy,
    ) -> Result<Vec<(String, u64)>> {
        let readable: Vec<AddressBookId> = self
            .books_of(actor, owner)
            .await?
            .into_iter()
            .map(|b| b.id)
            .filter(|id| books.contains(id))
            .collect();
        let sort = match sort {
            SortBy::Surname => CardSort::Surname,
            _ => CardSort::Given,
        };
        let initials = self.store.card_initials(owner, &readable, sort).await?;
        Ok(letters_from(initials))
    }

    /// The expected version for a precondition.
    async fn expect_for(
        &self,
        owner: AccountId,
        book: AddressBookId,
        resource_name: &str,
        precondition: &Precondition,
    ) -> Result<Expect> {
        Ok(match precondition {
            Precondition::None => Expect::Any,
            Precondition::IfNoneMatch => Expect::Absent,
            Precondition::IfMatch(tag) if tag.trim() == "*" => {
                let existing = self
                    .store
                    .card_by_name(owner, book, resource_name)
                    .await?
                    .ok_or(ContactsError::PreconditionFailed)?;
                Expect::Version {
                    id: existing.meta.id,
                    modseq: existing.meta.modseq,
                }
            }
            Precondition::IfMatch(tag) => {
                let (id, modseq) = parse_etag(tag).ok_or(ContactsError::PreconditionFailed)?;
                Expect::Version { id, modseq }
            }
        })
    }

    /// Validates, indexes and moves binaries out: the store's view of a
    /// card.
    async fn prepare(
        &self,
        owner: AccountId,
        book: AddressBookId,
        resource_name: &str,
        card: &Card,
    ) -> Result<NewCard> {
        if !valid_resource_name(resource_name) {
            return Err(ContactsError::Refused(Refusal::InvalidName));
        }
        card.validate_stored()?;
        // Size, line and member limits hold for whatever the caller built.
        let text = card.to_text();
        let card = rp_vcard::parse(&text, &Limits::STORED)?;
        let uid = card
            .uid()
            .map(str::to_owned)
            .unwrap_or_else(|| derived_uid(resource_name));
        if !rp_vcard::valid_uid(&uid) {
            return Err(ContactsError::Invalid(rp_vcard::VCardError::Invalid(
                "the UID is empty, too long or has controls",
            )));
        }
        let index = card.index();
        let tokens = card_tokens(&card, &index);
        let mut stored = card.clone();
        let binaries = stored.extract_binaries(BLOB_THRESHOLD);
        let mut blobs = Vec::with_capacity(binaries.len());
        if !binaries.is_empty() {
            let org = self.org_of(owner).await?;
            for bytes in binaries {
                let size = bytes.len() as u64;
                let hash: BlobHash = self.blobs.put(org, Arc::new(bytes)).await?;
                blobs.push(NewCardBlob { hash, size });
            }
        }
        Ok(NewCard {
            book_id: book,
            resource_name: resource_name.to_owned(),
            uid,
            version: card.version().as_str().to_owned(),
            vcard: stored.to_text(),
            size: text.len() as u64,
            kind: index.kind.as_str().to_owned(),
            display_name: index.display_name,
            sort_given: index.sort_given,
            sort_surname: index.sort_surname,
            organization: index.organization,
            emails: index.emails,
            tokens,
            members: index.members,
            has_photo: index.has_photo,
            has_key: index.has_key,
            blobs,
            now: unix_now(),
        })
    }

    /// Creates or replaces. Validates, enforces permissions, UID uniqueness
    /// and limits, moves binaries out, indexes, stores, logs, publishes.
    pub async fn put(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
        resource_name: &str,
        card: Card,
        precondition: Precondition,
    ) -> Result<PutResult> {
        self.checked(actor, owner, book, Operation::WriteCards)
            .await?;
        let expect = self
            .expect_for(owner, book, resource_name, &precondition)
            .await?;
        let new = self.prepare(owner, book, resource_name, &card).await?;
        let outcome = self.store.put_card(owner, new, expect).await?;
        self.changed(owner);
        Ok(PutResult {
            meta: CardMeta::from_record(owner, outcome.meta),
            created: outcome.created,
            rewritten: false,
        })
    }

    /// JMAP create: gives the card a UID if it has none (`urn:uuid:` and a
    /// random UUID) and picks the resource name (section 2.4).
    pub async fn create(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
        mut card: Card,
    ) -> Result<PutResult> {
        self.checked(actor, owner, book, Operation::WriteCards)
            .await?;
        if card.uid().is_none() {
            card.set_uid(&format!("urn:uuid:{}", uuid::Uuid::new_v4()));
        }
        let uid = card.uid().unwrap_or_default().to_owned();
        for attempt in 1..=20 {
            let name = resource_name_for(&uid, attempt);
            if self.store.card_by_name(owner, book, &name).await?.is_some() {
                continue;
            }
            match self
                .put(
                    actor,
                    owner,
                    book,
                    &name,
                    card.clone(),
                    Precondition::IfNoneMatch,
                )
                .await
            {
                // Taken between the check and the write.
                Err(ContactsError::PreconditionFailed) => continue,
                other => return other,
            }
        }
        Err(ContactsError::PreconditionFailed)
    }

    pub async fn delete(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
        resource_name: &str,
        precondition: Precondition,
    ) -> Result<()> {
        self.checked(actor, owner, book, Operation::WriteCards)
            .await?;
        if self
            .store
            .card_by_name(owner, book, resource_name)
            .await?
            .is_none()
        {
            return Err(ContactsError::NotFound);
        }
        let expect = self
            .expect_for(owner, book, resource_name, &precondition)
            .await?;
        self.store
            .delete_card(owner, book, resource_name, expect, unix_now())
            .await?;
        self.changed(owner);
        Ok(())
    }

    /// Within one owner only; write access on both books.
    #[allow(clippy::too_many_arguments)]
    pub async fn move_card(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        from: AddressBookId,
        resource_name: &str,
        to: AddressBookId,
        new_name: &str,
        precondition: Precondition,
    ) -> Result<PutResult> {
        self.checked(actor, owner, from, Operation::WriteCards)
            .await?;
        self.checked(actor, owner, to, Operation::WriteCards)
            .await?;
        if !valid_resource_name(new_name) {
            return Err(ContactsError::Refused(Refusal::InvalidName));
        }
        let expect = self
            .expect_for(owner, from, resource_name, &precondition)
            .await?;
        let meta = self
            .store
            .move_card(owner, from, resource_name, to, new_name, expect, unix_now())
            .await?;
        self.changed(owner);
        Ok(PutResult {
            meta: CardMeta::from_record(owner, meta),
            created: false,
            rewritten: false,
        })
    }

    /// Imports a `.vcf` file (section 5.7). Each card is its own
    /// transaction, so a failure part-way leaves the cards stored so far.
    pub async fn import(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
        file: &[u8],
        on_duplicate: OnDuplicate,
    ) -> Result<ImportReport> {
        self.checked(actor, owner, book, Operation::WriteCards)
            .await?;
        if file.len() > crate::MAX_IMPORT_SIZE {
            return Err(ContactsError::Refused(Refusal::TooLarge));
        }
        let cards = rp_vcard::parse_many(file, &Limits::STORED, crate::MAX_IMPORT_CARDS)
            .map_err(|_| ContactsError::Refused(Refusal::TooLarge))?;
        let mut report = ImportReport {
            old_state: self.store.contact_states(owner).await?.contact_card,
            ..ImportReport::default()
        };
        for (index, parsed) in cards.into_iter().enumerate() {
            let mut card = match parsed {
                Ok(card) => card,
                Err(error) => {
                    report
                        .not_created
                        .push((index, ContactsError::from(error).kind()));
                    continue;
                }
            };
            if card.uid().is_none() {
                card.set_uid(&format!("urn:uuid:{}", uuid::Uuid::new_v4()));
            }
            let uid = card.uid().unwrap_or_default().to_owned();
            let existing = self
                .store
                .cards_by_uids(owner, std::slice::from_ref(&uid))
                .await?;
            let result = match (existing.first(), on_duplicate) {
                (None, _) => self.create(actor, owner, book, card).await,
                (Some(old), OnDuplicate::Replace) if old.book_id == book => {
                    let precondition =
                        Precondition::IfMatch(format!("\"{}-{}\"", old.id, old.modseq));
                    self.put(actor, owner, book, &old.resource_name, card, precondition)
                        .await
                }
                (Some(_), OnDuplicate::Copy) => {
                    card.set_uid(&format!("urn:uuid:{}", uuid::Uuid::new_v4()));
                    self.create(actor, owner, book, card).await
                }
                (Some(old), _) => {
                    report.skipped.push(Skipped {
                        index,
                        uid,
                        existing: old.id,
                    });
                    continue;
                }
            };
            match result {
                Ok(put) => report.created.push((index, put.meta.id)),
                Err(error @ (ContactsError::Store(_) | ContactsError::Blob(_))) => {
                    return Err(error);
                }
                Err(error) => report.not_created.push((index, error.kind())),
            }
        }
        report.new_state = self.store.contact_states(owner).await?.contact_card;
        Ok(report)
    }

    /// The whole book as one `.vcf`, each card in its stored version.
    pub async fn export(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
    ) -> Result<Vec<u8>> {
        let metas = self.list(actor, owner, book).await?;
        let mut out = String::new();
        for chunk in metas.chunks(200) {
            let names: Vec<String> = chunk.iter().map(|m| m.resource_name.clone()).collect();
            let mut cards = self.cards_by_names(actor, owner, book, &names).await?;
            cards.sort_by(|a, b| a.meta.resource_name.cmp(&b.meta.resource_name));
            for card in cards {
                out.push_str(&card.card.to_text());
            }
        }
        Ok(out.into_bytes())
    }

    /// The me card (CS:me-card). Own books only; None clears.
    pub async fn set_me_card(&self, actor: &Actor<'_>, card: Option<CardId>) -> Result<()> {
        let owner = actor.account.id;
        if let Some(id) = card {
            let record = self
                .store
                .card(owner, id)
                .await?
                .ok_or(ContactsError::NotFound)?;
            self.checked(actor, owner, record.meta.book_id, Operation::SetMeCard)
                .await?;
        }
        self.store.set_me_card(owner, card).await?;
        Ok(())
    }

    pub async fn me_card(&self, actor: &Actor<'_>) -> Result<Option<CardMeta>> {
        let owner = actor.account.id;
        Ok(self
            .store
            .me_card(owner)
            .await?
            .map(|r| CardMeta::from_record(owner, r)))
    }

    /// Members resolved to addresses (section 2.7). Groups are never
    /// expanded recursively: a member that is a group counts as unresolved.
    pub async fn expand_group(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: CardId,
    ) -> Result<Expansion> {
        let group = self.card(actor, owner, id).await?;
        if group.meta.kind != Kind::Group {
            return Err(ContactsError::Refused(Refusal::NotAGroup));
        }
        let readable: Vec<BookView> = self.books_of(actor, owner).await?;
        let readable: Vec<AddressBookId> = readable.iter().map(|b| b.id).collect();
        let members = group.card.members();
        let mut uids: Vec<String> = Vec::new();
        for m in &members {
            if let Some(bare) = m.strip_prefix("urn:uuid:") {
                uids.push(m.clone());
                uids.push(bare.to_owned());
            }
        }
        let candidates: Vec<_> = self
            .store
            .cards_by_uids(owner, &uids)
            .await?
            .into_iter()
            .filter(|c| readable.contains(&c.book_id))
            .collect();
        let mut expansion = Expansion::default();
        for member in members {
            if let Some(address) = member
                .get(..7)
                .filter(|p| p.eq_ignore_ascii_case("mailto:"))
                .map(|_| member[7..].trim().to_lowercase())
            {
                if address.is_empty() {
                    expansion.unresolved += 1;
                    continue;
                }
                let card = self
                    .store
                    .cards_with_email(owner, &[group.meta.book], &address)
                    .await?
                    .into_iter()
                    .next();
                expansion.members.push(Member {
                    name: card.as_ref().map(|c| c.display_name.clone()),
                    email: address,
                    card: card.map(|c| c.id),
                });
                continue;
            }
            let Some(bare) = member.strip_prefix("urn:uuid:") else {
                expansion.unresolved += 1;
                continue;
            };
            let matching =
                |c: &&rp_store::contacts::CardMetaRecord| c.uid == member || c.uid == bare;
            let found = candidates
                .iter()
                .filter(matching)
                .find(|c| c.book_id == group.meta.book)
                .or_else(|| candidates.iter().find(matching));
            match found {
                Some(card) if card.kind != "group" && card.primary_email.is_some() => {
                    expansion.members.push(Member {
                        name: Some(card.display_name.clone()),
                        email: card.primary_email.clone().unwrap_or_default(),
                        card: Some(card.id),
                    });
                }
                _ => expansion.unresolved += 1,
            }
        }
        Ok(expansion)
    }

    /// Whether the actor may write to a book (for protocol layers that
    /// show privileges).
    pub async fn can_write(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        book: AddressBookId,
    ) -> Result<bool> {
        Ok(self
            .access_to(actor, owner, book)
            .await?
            .is_some_and(|b| matches!(b.access, Access::Owner | Access::Write)))
    }
}
