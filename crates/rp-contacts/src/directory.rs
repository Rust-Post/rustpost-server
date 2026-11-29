//! The directory (GAL) of an organization (docs/contacts.md 2.8, 3.3): one
//! search function for every protocol, listings, sync, and the generated
//! vCards.

use crate::cards::letters_from;
use crate::{AccountId, ContactsError, OrgId, Refusal, Result, Seq, SortBy};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rp_store::contacts::{ContactStore, DirectoryEntryRecord, DirectoryIndexUpdate, DirectorySort};
use rp_vcard::{Card, Line, Tokens, Version, fold, value};
use std::sync::Arc;

/// The `PRODID` of generated directory cards.
pub const PRODID: &str = "-//RustPost//Directory//EN";
/// A filter without an indexable term is evaluated over every entry only
/// up to this many entries.
pub const MAX_SCAN: u64 = 2_000;
/// Results of one authenticated search, at most.
pub const MAX_RESULTS: usize = 1_000;
/// Candidates an index lookup may bring back before filtering.
const MAX_CANDIDATES: usize = 5_000;

/// Who searches, which decides what may be asked and what is returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    /// A signed-in user of `org`: the full directory of visible entries.
    Authenticated { org: OrgId, viewer: AccountId },
    /// Anonymous lookup (later, for LDAP): only `Filter::Equals(Field::Email,
    /// _)`, one result, rate-limited by the caller. Anything else:
    /// `Forbidden`.
    PublicRestricted { org: OrgId },
}

impl View {
    pub fn org(&self) -> OrgId {
        match self {
            View::Authenticated { org, .. } | View::PublicRestricted { org } => *org,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

/// The shape of an LDAP filter (RFC 4515), restricted to what an address
/// book needs. `Prefix`, `Text` and `Any` go to the token index; `Equals`
/// on Email and Uid to exact lookups; the rest is evaluated on candidates.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Filter {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
    Equals(Field, String),
    Prefix(Field, String),
    Contains(Field, String),
    Present(Field),
    /// Free text: every word a prefix of some token (section 2.9).
    Text(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Query {
    pub filter: Filter,
    pub sort: SortBy,
    /// Continue after this key (paged results): `(sort key, entry id)`.
    pub after: Option<(String, i64)>,
}

/// One visible directory entry.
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
    /// The organization's name, for `ORG` (today the domain it was created
    /// for).
    pub organization: String,
    pub sort_given: String,
    pub sort_surname: String,
}

impl Entry {
    /// `"g<id>-<modseq>"`, quotes included.
    pub fn etag(&self) -> String {
        format!("\"g{}-{}\"", self.id, self.modseq)
    }

    /// `<account id>.vcf`.
    pub fn resource_name(&self) -> String {
        match &self.account {
            Some(id) => format!("{id}.vcf"),
            None => format!("g{}.vcf", self.id),
        }
    }

    fn sort_key(&self, sort: SortBy) -> &str {
        match sort {
            SortBy::Surname => &self.sort_surname,
            _ => &self.sort_given,
        }
    }

    fn values(&self, field: Field) -> Vec<&str> {
        fn one(v: &Option<String>) -> Vec<&str> {
            v.as_deref().into_iter().collect()
        }
        match field {
            Field::Name => vec![self.display_name.as_str()],
            Field::GivenName => one(&self.given_name),
            Field::Surname => one(&self.surname),
            Field::Email => self.emails.iter().map(String::as_str).collect(),
            Field::Title => one(&self.title),
            Field::Department => one(&self.department),
            Field::Phone => [&self.work_phone, &self.mobile_phone]
                .into_iter()
                .flat_map(|p| p.as_deref())
                .collect(),
            Field::Uid => vec![self.uid.as_str()],
            Field::Any => {
                let mut all = vec![self.display_name.as_str(), self.uid.as_str()];
                for v in [
                    &self.given_name,
                    &self.surname,
                    &self.title,
                    &self.department,
                    &self.work_phone,
                    &self.mobile_phone,
                ] {
                    all.extend(v.as_deref());
                }
                all.extend(self.emails.iter().map(String::as_str));
                all
            }
        }
    }

    /// The tokens of the entry, without start marks (for evaluating
    /// `Text` on candidates).
    fn plain_tokens(&self) -> Vec<String> {
        entry_tokens(self)
            .into_iter()
            .filter(|t| !t.starts_with(rp_vcard::START))
            .collect()
    }
}

/// The index tokens of an entry (section 2.9).
fn entry_tokens(entry: &Entry) -> Vec<String> {
    let mut tokens = Tokens::new();
    tokens.display_name(&entry.display_name);
    if let Some(g) = &entry.given_name {
        tokens.words(g, true);
    }
    if let Some(s) = &entry.surname {
        tokens.words(s, true);
    }
    for v in [&entry.title, &entry.department].into_iter().flatten() {
        tokens.words(v, false);
    }
    for e in &entry.emails {
        tokens.email(e);
    }
    for p in [&entry.work_phone, &entry.mobile_phone]
        .into_iter()
        .flatten()
    {
        tokens.phone(p);
    }
    tokens.finish()
}

/// A key published in the directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectoryKey {
    pub media_type: String,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Page {
    pub entries: Vec<Entry>,
    /// The cursor to continue from, when more matched.
    pub next: Option<(String, i64)>,
    /// More entries matched than were returned.
    pub truncated: bool,
}

/// Changes after a directory sync token.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirSyncPage {
    pub changed: Vec<Entry>,
    /// Resource names of entries that are gone or not visible.
    pub removed: Vec<String>,
    pub token: Seq,
    pub more: bool,
}

fn store_sort(sort: SortBy) -> DirectorySort {
    match sort {
        SortBy::Surname => DirectorySort::Surname,
        _ => DirectorySort::Given,
    }
}

fn entry_from(record: DirectoryEntryRecord, organization: &str) -> Entry {
    Entry {
        id: record.id,
        uid: record.uid,
        account: record.account_id,
        display_name: record.display_name,
        given_name: record.fields.given_name,
        surname: record.fields.surname,
        emails: record.emails,
        title: record.fields.title,
        department: record.fields.department,
        work_phone: record.fields.work_phone,
        mobile_phone: record.fields.mobile_phone,
        has_keys: record.has_keys,
        modseq: record.modseq,
        updated_at: record.updated_at,
        organization: organization.to_owned(),
        sort_given: record.sort_given,
        sort_surname: record.sort_surname,
    }
}

/// Where the candidates of a filter come from.
enum Plan {
    Ids(Vec<i64>),
    All,
}

#[derive(Clone)]
pub struct Directory {
    store: Arc<dyn ContactStore>,
}

impl Directory {
    pub(crate) fn new(store: Arc<dyn ContactStore>) -> Self {
        Self { store }
    }

    async fn organization(&self, org: OrgId) -> Result<String> {
        Ok(self.store.org_name(org).await?.unwrap_or_default())
    }

    async fn visible(&self, view: &View, records: Vec<DirectoryEntryRecord>) -> Result<Vec<Entry>> {
        let org = view.org();
        let name = self.organization(org).await?;
        Ok(records
            .into_iter()
            .filter(|r| r.org_id == org && r.visible())
            .map(|r| entry_from(r, &name))
            .collect())
    }

    /// The candidates of a filter, or `None` when it has no indexable term.
    async fn plan(&self, org: OrgId, filter: &Filter, large: bool) -> Result<Option<Plan>> {
        let prefixes = |text: &str| rp_vcard::tokens(&[text]);
        let ids = |list: Vec<i64>| Ok(Some(Plan::Ids(list)));
        match filter {
            Filter::Text(text) => {
                let terms = rp_vcard::query_terms(text);
                if terms.is_empty() {
                    return ids(Vec::new());
                }
                ids(self
                    .store
                    .directory_token_search(org, &terms, MAX_CANDIDATES)
                    .await?)
            }
            Filter::Equals(Field::Email, address) => {
                ids(self.store.directory_by_email(org, address).await?)
            }
            Filter::Equals(Field::Uid, uid) => ids(self
                .store
                .directory_entry_by_uid(org, uid)
                .await?
                .map(|e| vec![e.id])
                .unwrap_or_default()),
            Filter::Prefix(Field::Uid, _) => Ok(None),
            Filter::Equals(_, text) | Filter::Prefix(_, text) => {
                let words = if matches!(filter, Filter::Prefix(Field::Phone, _)) {
                    vec![text.chars().filter(char::is_ascii_digit).collect()]
                } else {
                    prefixes(text)
                };
                if words.iter().all(String::is_empty) {
                    return Ok(None);
                }
                ids(self
                    .store
                    .directory_token_search(org, &words, MAX_CANDIDATES)
                    .await?)
            }
            // On a large directory, `contains` is looked up as the start of
            // a word: what people type (docs/contacts.md 3.3, settled).
            Filter::Contains(field, text) if large && *field != Field::Uid => {
                let words = prefixes(text);
                if words.is_empty() || text.trim().chars().count() < 2 {
                    return Ok(None);
                }
                ids(self
                    .store
                    .directory_token_search(org, &words, MAX_CANDIDATES)
                    .await?)
            }
            Filter::And(list) => {
                let mut best: Option<Vec<i64>> = None;
                for f in list {
                    if let Some(Plan::Ids(found)) = Box::pin(self.plan(org, f, large)).await? {
                        best = Some(match best {
                            None => found,
                            Some(prev) => prev.into_iter().filter(|i| found.contains(i)).collect(),
                        });
                    }
                }
                Ok(best.map(Plan::Ids))
            }
            Filter::Or(list) => {
                let mut all: Vec<i64> = Vec::new();
                for f in list {
                    match Box::pin(self.plan(org, f, large)).await? {
                        Some(Plan::Ids(found)) => all.extend(found),
                        Some(Plan::All) => return Ok(Some(Plan::All)),
                        None => return Ok(None),
                    }
                }
                all.sort_unstable();
                all.dedup();
                ids(all)
            }
            Filter::Not(_) | Filter::Present(_) | Filter::Contains(..) => Ok(None),
        }
    }

    /// The one search. `limit` is capped by the view (Authenticated 1,000,
    /// PublicRestricted 1). A filter with no indexable term (only Not,
    /// Present or Contains) is refused with `Refusal::FilterTooBroad`
    /// unless the view is Authenticated and the directory has at most
    /// 2,000 entries, when it is evaluated over all of them.
    pub async fn search(&self, view: &View, query: &Query, limit: usize) -> Result<Page> {
        let org = view.org();
        let limit = match view {
            View::Authenticated { .. } => limit.min(MAX_RESULTS),
            View::PublicRestricted { .. } => {
                if !matches!(query.filter, Filter::Equals(Field::Email, _)) {
                    return Err(ContactsError::Forbidden);
                }
                limit.min(1)
            }
        };
        let total = self.store.directory_count(org).await?;
        let large = total > MAX_SCAN;
        let plan = match self.plan(org, &query.filter, large).await? {
            Some(plan) => plan,
            None if !large && matches!(view, View::Authenticated { .. }) => Plan::All,
            None => return Err(ContactsError::Refused(Refusal::FilterTooBroad)),
        };
        let records = match plan {
            Plan::Ids(ids) => self.store.directory_entries(org, &ids).await?,
            Plan::All => {
                self.store
                    .directory_window(org, store_sort(query.sort), 0, MAX_SCAN as usize)
                    .await?
                    .0
            }
        };
        let mut matched: Vec<Entry> = self
            .visible(view, records)
            .await?
            .into_iter()
            .filter(|e| evaluate(&query.filter, e))
            .collect();
        matched.sort_by(|a, b| (a.sort_key(query.sort), a.id).cmp(&(b.sort_key(query.sort), b.id)));
        if let Some((key, id)) = &query.after {
            matched.retain(|e| (e.sort_key(query.sort), e.id) > (key.as_str(), *id));
        }
        let truncated = matched.len() > limit;
        matched.truncate(limit);
        let next = matched
            .last()
            .filter(|_| truncated)
            .map(|e| (e.sort_key(query.sort).to_owned(), e.id));
        Ok(Page {
            entries: matched,
            next,
            truncated,
        })
    }

    pub async fn entry(&self, view: &View, id: i64) -> Result<Option<Entry>> {
        let records = self.store.directory_entries(view.org(), &[id]).await?;
        Ok(self.visible(view, records).await?.pop())
    }

    pub async fn entry_by_uid(&self, view: &View, uid: &str) -> Result<Option<Entry>> {
        let record = self.store.directory_entry_by_uid(view.org(), uid).await?;
        Ok(self
            .visible(view, record.into_iter().collect())
            .await?
            .pop())
    }

    /// The entry of an account, when visible in the view's organization.
    pub async fn entry_of(&self, view: &View, account: AccountId) -> Result<Option<Entry>> {
        let record = self.store.directory_entry_by_account(account).await?;
        Ok(self
            .visible(view, record.into_iter().collect())
            .await?
            .pop())
    }

    /// Visible entries by resource name (`<account id>.vcf`).
    pub async fn entries_by_resource(&self, view: &View, names: &[String]) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        for name in names {
            let Some(id) = name
                .strip_suffix(".vcf")
                .and_then(|n| n.parse::<AccountId>().ok())
            else {
                continue;
            };
            if let Some(entry) = self.entry_of(view, id).await? {
                out.push(entry);
            }
        }
        Ok(out)
    }

    /// Window for the sorted list (JMAP query with position), and its
    /// total.
    pub async fn window(
        &self,
        view: &View,
        sort: SortBy,
        position: u64,
        limit: usize,
    ) -> Result<(Vec<Entry>, u64)> {
        if matches!(view, View::PublicRestricted { .. }) {
            return Err(ContactsError::Forbidden);
        }
        let (records, total) = self
            .store
            .directory_window(
                view.org(),
                store_sort(sort),
                position,
                limit.min(MAX_RESULTS),
            )
            .await?;
        Ok((self.visible(view, records).await?, total))
    }

    pub async fn letters(&self, view: &View, sort: SortBy) -> Result<Vec<(String, u64)>> {
        if matches!(view, View::PublicRestricted { .. }) {
            return Err(ContactsError::Forbidden);
        }
        let initials = self
            .store
            .directory_initials(view.org(), store_sort(sort))
            .await?;
        Ok(letters_from(initials))
    }

    /// `(change_seq, tombstone_floor)`: the ctag, sync token and JMAP state.
    pub async fn state(&self, org: OrgId) -> Result<(Seq, Seq)> {
        Ok(self.store.directory_state(org).await?.unwrap_or((0, 0)))
    }

    /// Visible entries changed after `since`, and removed ones (hidden,
    /// disabled or deleted), for sync-collection and JMAP state checks.
    pub async fn changes(
        &self,
        view: &View,
        since: Option<Seq>,
        limit: usize,
    ) -> Result<DirSyncPage> {
        if matches!(view, View::PublicRestricted { .. }) {
            return Err(ContactsError::Forbidden);
        }
        let org = view.org();
        let page = self
            .store
            .directory_changes(org, since.unwrap_or(0), limit)
            .await?;
        let name = self.organization(org).await?;
        Ok(DirSyncPage {
            changed: page
                .changed
                .into_iter()
                .map(|r| entry_from(r, &name))
                .collect(),
            removed: page.removed,
            token: page.token,
            more: page.more,
        })
    }

    pub async fn keys(&self, org: OrgId, entry: i64) -> Result<Vec<DirectoryKey>> {
        Ok(self
            .store
            .directory_keys(org, entry)
            .await?
            .into_iter()
            .map(|k| DirectoryKey {
                media_type: k.media_type,
                data: k.data,
            })
            .collect())
    }

    /// The generated vCard (section 2.8). Equal `modseq` gives equal bytes.
    pub fn card(&self, entry: &Entry, keys: &[DirectoryKey], version: Version) -> Card {
        generate(entry, keys, version)
    }

    /// The token job (section 2.9).
    pub(crate) async fn index(&self, limit: usize) -> Result<usize> {
        let pending = self.store.unindexed_directory_entries(limit).await?;
        if pending.is_empty() {
            return Ok(0);
        }
        let updates: Vec<DirectoryIndexUpdate> = pending
            .into_iter()
            .map(|record| {
                let org_id = record.org_id;
                let modseq = record.modseq;
                let id = record.id;
                let entry = entry_from(record, "");
                let (sort_given, sort_surname) = rp_vcard::sort_keys(
                    entry.given_name.as_deref(),
                    entry.surname.as_deref(),
                    &entry.display_name,
                );
                DirectoryIndexUpdate {
                    org_id,
                    id,
                    modseq,
                    tokens: entry_tokens(&entry),
                    sort_given,
                    sort_surname,
                }
            })
            .collect();
        Ok(self.store.index_directory_entries(updates).await? as usize)
    }
}

/// Evaluates a filter on one entry (folded comparisons).
pub(crate) fn evaluate(filter: &Filter, entry: &Entry) -> bool {
    let folded = |field: Field| -> Vec<String> {
        entry
            .values(field)
            .into_iter()
            .map(|v| {
                if field == Field::Phone {
                    v.chars().filter(char::is_ascii_digit).collect()
                } else {
                    fold(v.trim())
                }
            })
            .collect()
    };
    let needle = |field: Field, text: &str| -> String {
        if field == Field::Phone {
            text.chars().filter(char::is_ascii_digit).collect()
        } else {
            fold(text.trim())
        }
    };
    match filter {
        Filter::And(list) => list.iter().all(|f| evaluate(f, entry)),
        Filter::Or(list) => list.iter().any(|f| evaluate(f, entry)),
        Filter::Not(inner) => !evaluate(inner, entry),
        Filter::Equals(field, text) => {
            let n = needle(*field, text);
            folded(*field).contains(&n)
        }
        Filter::Prefix(field, text) => {
            let n = needle(*field, text);
            folded(*field)
                .iter()
                .any(|v| v.starts_with(&n) || v.split(' ').any(|w| w.starts_with(&n)))
        }
        Filter::Contains(field, text) => {
            let n = needle(*field, text);
            folded(*field).iter().any(|v| v.contains(&n))
        }
        Filter::Present(field) => entry.values(*field).iter().any(|v| !v.trim().is_empty()),
        Filter::Text(text) => {
            let tokens = entry.plain_tokens();
            let words = rp_vcard::tokens(&[text]);
            !words.is_empty()
                && words
                    .iter()
                    .all(|w| tokens.iter().any(|t| t.starts_with(w)))
        }
    }
}

fn rev(seconds: i64) -> String {
    value::format_timestamp(seconds)
}

/// A phone number as a `tel:` URI value when it can be one.
fn tel_uri(number: &str) -> Option<String> {
    let candidate = number.trim().replace(' ', "-");
    value::is_tel_uri_number(&candidate).then(|| format!("tel:{candidate}"))
}

fn generate(entry: &Entry, keys: &[DirectoryKey], version: Version) -> Card {
    let v4 = version == Version::V4;
    let mut card = Card::new(version);
    card.set(Line::new("PRODID", PRODID));
    if v4 {
        card.push(Line::new("KIND", "individual"));
    }
    card.push(Line::new("UID", entry.uid.clone()));
    card.push(Line::text_value("FN", &entry.display_name));
    let n = match (&entry.surname, &entry.given_name) {
        (None, None) => format!(";{};;;", value::escape(&entry.display_name)),
        (s, g) => format!(
            "{};{};;;",
            value::escape(s.as_deref().unwrap_or("")),
            value::escape(g.as_deref().unwrap_or(""))
        ),
    };
    card.push(Line::new("N", n));
    for (i, email) in entry.emails.iter().enumerate() {
        let line = if v4 {
            let line = Line::new("EMAIL", value::escape(email)).with_param("TYPE", "work");
            if i == 0 {
                line.with_param("PREF", "1")
            } else {
                line
            }
        } else {
            let mut line = Line::new("EMAIL", value::escape(email));
            let mut types = vec!["INTERNET".to_owned(), "WORK".to_owned()];
            if i == 0 {
                types.push("pref".into());
            }
            line.params.push(rp_vcard::Param {
                name: "TYPE".into(),
                values: types,
            });
            line
        };
        card.push(line);
    }
    if let Some(department) = &entry.department {
        card.push(Line::new(
            "ORG",
            format!(
                "{};{}",
                value::escape(&entry.organization),
                value::escape(department)
            ),
        ));
    }
    if let Some(title) = &entry.title {
        card.push(Line::text_value("TITLE", title));
    }
    let phones = [
        (&entry.work_phone, ["WORK", "VOICE"].as_slice()),
        (&entry.mobile_phone, ["CELL"].as_slice()),
    ];
    for (number, types) in phones {
        let Some(number) = number else {
            continue;
        };
        let mut line = match (v4, tel_uri(number)) {
            (true, Some(uri)) => Line::new("TEL", uri).with_param("VALUE", "uri"),
            _ => Line::new("TEL", value::escape(number)),
        };
        let values: Vec<String> = types
            .iter()
            .map(|t| {
                if v4 {
                    t.to_ascii_lowercase()
                } else {
                    (*t).to_owned()
                }
            })
            .collect();
        line.params.push(rp_vcard::Param {
            name: "TYPE".into(),
            values: if v4 { vec![values.join(",")] } else { values },
        });
        card.push(line);
    }
    for key in keys {
        let data = STANDARD.encode(&key.data);
        let line = if v4 {
            Line::new("KEY", format!("data:{};base64,{data}", key.media_type))
        } else {
            let token = match key.media_type.as_str() {
                "application/pgp-keys" => "PGP-KEYS".to_owned(),
                "application/pkix-cert" => "X509".to_owned(),
                other => other.to_owned(),
            };
            Line::new("KEY", data)
                .with_param("ENCODING", "b")
                .with_param("TYPE", token)
        };
        card.push(line);
    }
    card.push(Line::new("REV", rev(entry.updated_at)));
    card
}
