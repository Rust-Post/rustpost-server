//! CardDAV (RFC 6352) over `rp-contacts` (docs/contacts.md, section 4):
//! address book homes, books, cards, the directory book and the directory
//! gateway, with their properties, methods and reports.

use crate::methods::{Want, normalize, parse_body, prop_response, status_response};
use crate::path::{self, BookCollection, Path};
use crate::props::{self, Name, Resource, WRITE_PRIVILEGES, ace, name, privileges, reports};
use crate::xml::{self, CARDDAV, CS, DAV, Element, escape, href};
use crate::{Ctx, DavError, DavResult, multistatus, status_line};
use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rp_calendar::Account;
use rp_contacts::{
    Access, BookChange, BookView, CardFilter, CardMeta, CardQuery, ContactsError, Entry, NewBook,
    OrgId, Precondition, Refusal, Seq, StoredCard, View,
};
use rp_vcard::{Card, Limits, Version};

/// `R:max-resource-size`.
const MAX_RESOURCE_SIZE: &str = "1048576";
/// `addressbook-multiget` hrefs.
const MAX_MULTIGET: usize = 1_000;
/// `addressbook-query` results in a book, and in the gateway.
const MAX_QUERY: usize = 1_000;
const MAX_GATEWAY: usize = 50;
/// Changes one `sync-collection` page returns.
const MAX_SYNC_PAGE: usize = 1_000;
const VCARD_TYPE: &str = "text/vcard; charset=utf-8";

/// An address book as one user addresses it.
#[derive(Clone, Debug)]
pub(crate) struct Book {
    pub view: BookView,
    /// The href of the collection in the viewer's home.
    pub href: String,
}

/// A CardDAV resource with what its properties need.
#[derive(Clone, Debug)]
pub(crate) enum Res {
    /// `/dav/addressbooks/`.
    Root,
    Home {
        /// The href of the me card, if one is set.
        me_card: Option<String>,
    },
    Book(Book),
    Card {
        book: Book,
        meta: CardMeta,
        /// The text the request gets, when it was loaded.
        text: Option<String>,
    },
    /// The directory, as `directory/` in a home or as the gateway.
    Directory {
        org: OrgId,
        seq: Seq,
        gateway: bool,
    },
    DirectoryCard {
        entry: Entry,
        text: Option<String>,
    },
}

fn sync_token(view: &BookView) -> String {
    format!("urn:rustpost:sync:ab:{}:{}", view.id, view.modseq)
}

fn directory_token(org: OrgId, seq: Seq) -> String {
    format!("urn:rustpost:sync:gal:{org}:{seq}")
}

const READ_ONLY: [(&str, &str); 2] = [(DAV, "read"), (DAV, "read-current-user-privilege-set")];

fn book_privileges(access: Access) -> String {
    if access.can_write() {
        privileges(&WRITE_PRIVILEGES[..7])
    } else {
        privileges(&READ_ONLY)
    }
}

fn address_data_types() -> String {
    "<R:address-data-type content-type=\"text/vcard\" version=\"3.0\"/>\
     <R:address-data-type content-type=\"text/vcard\" version=\"4.0\"/>"
        .into()
}

fn collations() -> String {
    ["i;ascii-casemap", "i;unicode-casemap", "i;octet"]
        .iter()
        .map(|c| format!("<R:supported-collation>{c}</R:supported-collation>"))
        .collect()
}

fn book_acl(view: &BookView) -> String {
    let mut out = ace(&path::principal(view.owner), &[(DAV, "all")]);
    for share in &view.shares {
        let grant: &[(&str, &str)] = match share.access {
            rp_contacts::ShareAccess::Write => &[(DAV, "read"), (DAV, "write")],
            rp_contacts::ShareAccess::Read => &[(DAV, "read")],
        };
        out.push_str(&ace(&path::principal(share.grantee), grant));
    }
    out
}

/// The value of a property of a CardDAV resource, or `None`.
pub(crate) fn value(me: &Account, res: &Res, ns: &str, local: &str) -> Option<String> {
    let me_principal = path::principal(me.id);
    match res {
        Res::Root => match (ns, local) {
            (DAV, "resourcetype") => Some("<D:collection/>".into()),
            (DAV, "displayname") => Some("RustPost".into()),
            (DAV, "current-user-privilege-set") => Some(privileges(&[(DAV, "read")])),
            (DAV, "supported-report-set") => Some(String::new()),
            _ => None,
        },
        Res::Home { me_card } => match (ns, local) {
            (DAV, "resourcetype") => Some("<D:collection/>".into()),
            (DAV, "displayname") => Some(escape(&me.display_name)),
            (DAV, "owner") => Some(href(&me_principal)),
            (CS, "me-card") => Some(me_card.as_deref().map(href).unwrap_or_default()),
            (DAV, "current-user-privilege-set") => Some(privileges(&WRITE_PRIVILEGES[..7])),
            (DAV, "supported-report-set") => Some(reports(&[(CARDDAV, "addressbook-multiget")])),
            (DAV, "acl") => Some(ace(&me_principal, &[(DAV, "all")])),
            _ => None,
        },
        Res::Book(book) => {
            let view = &book.view;
            match (ns, local) {
                (DAV, "resourcetype") => {
                    let mut types = "<D:collection/><R:addressbook/>".to_owned();
                    if view.access != Access::Owner {
                        types.push_str("<CS:shared/>");
                    } else if !view.shares.is_empty() {
                        types.push_str("<CS:shared-owner/>");
                    }
                    Some(types)
                }
                (DAV, "displayname") => Some(escape(&view.name)),
                (CARDDAV, "addressbook-description") => view.description.as_deref().map(escape),
                (DAV, "owner") => Some(href(&path::principal(view.owner))),
                (DAV, "acl") => Some(book_acl(view)),
                (DAV, "current-user-privilege-set") => Some(book_privileges(view.access)),
                (DAV, "sync-token") => Some(escape(&sync_token(view))),
                (CS, "getctag") => Some(escape(&view.ctag())),
                _ => collection_value(ns, local, true),
            }
        }
        Res::Directory { org, seq, gateway } => match (ns, local) {
            (DAV, "resourcetype") if *gateway => {
                Some("<D:collection/><R:addressbook/><R:directory/>".into())
            }
            (DAV, "resourcetype") => Some("<D:collection/><R:addressbook/>".into()),
            (DAV, "displayname") => Some("Directory".into()),
            (DAV, "current-user-privilege-set") => Some(privileges(&READ_ONLY)),
            (DAV, "sync-token") if !gateway => Some(escape(&directory_token(*org, *seq))),
            (CS, "getctag") if !gateway => Some(format!("\"{seq}\"")),
            (DAV, "supported-report-set") if *gateway => Some(reports(&[
                (CARDDAV, "addressbook-query"),
                (CARDDAV, "addressbook-multiget"),
            ])),
            _ => collection_value(ns, local, !gateway),
        },
        Res::Card { book, meta, text } => match (ns, local) {
            (DAV, "resourcetype") => Some(String::new()),
            (DAV, "getetag") => Some(escape(&meta.etag())),
            (DAV, "getcontenttype") => Some(VCARD_TYPE.into()),
            (DAV, "getcontentlength") => Some(
                text.as_ref()
                    .map_or(meta.size, |t| t.len() as u64)
                    .to_string(),
            ),
            (DAV, "getlastmodified") => Some(props::http_date(meta.updated_at)),
            (DAV, "owner") => Some(href(&path::principal(book.view.owner))),
            (DAV, "current-user-privilege-set") => Some(book_privileges(book.view.access)),
            (CARDDAV, "address-data") => text.as_deref().map(escape),
            _ => None,
        },
        Res::DirectoryCard { entry, text } => match (ns, local) {
            (DAV, "resourcetype") => Some(String::new()),
            (DAV, "getetag") => Some(escape(&entry.etag())),
            (DAV, "getcontenttype") => Some(VCARD_TYPE.into()),
            (DAV, "getcontentlength") => text.as_ref().map(|t| t.len().to_string()),
            (DAV, "getlastmodified") => Some(props::http_date(entry.updated_at)),
            (DAV, "current-user-privilege-set") => Some(privileges(&READ_ONLY)),
            (CARDDAV, "address-data") => text.as_deref().map(escape),
            _ => None,
        },
    }
}

/// Properties every address book collection has.
fn collection_value(ns: &str, local: &str, sync: bool) -> Option<String> {
    match (ns, local) {
        (CARDDAV, "supported-address-data") => Some(address_data_types()),
        (CARDDAV, "max-resource-size") => Some(MAX_RESOURCE_SIZE.into()),
        (CARDDAV, "supported-collation-set") => Some(collations()),
        (DAV, "supported-report-set") => {
            let mut list = vec![
                (CARDDAV, "addressbook-query"),
                (CARDDAV, "addressbook-multiget"),
            ];
            if sync {
                list.push((DAV, "sync-collection"));
            }
            list.push((DAV, "expand-property"));
            Some(reports(&list))
        }
        _ => None,
    }
}

pub(crate) fn allprop(res: &Res) -> Vec<Name> {
    match res {
        Res::Card { .. } | Res::DirectoryCard { .. } => vec![
            name(DAV, "resourcetype"),
            name(DAV, "getetag"),
            name(DAV, "getcontenttype"),
            name(DAV, "getcontentlength"),
            name(DAV, "getlastmodified"),
        ],
        _ => vec![name(DAV, "resourcetype"), name(DAV, "displayname")],
    }
}

pub(crate) fn propnames(me: &Account, res: &Res) -> Vec<Name> {
    const CANDIDATES: [(&str, &str); 17] = [
        (DAV, "resourcetype"),
        (DAV, "displayname"),
        (DAV, "owner"),
        (DAV, "acl"),
        (DAV, "current-user-privilege-set"),
        (DAV, "supported-report-set"),
        (DAV, "sync-token"),
        (DAV, "getetag"),
        (DAV, "getcontenttype"),
        (DAV, "getcontentlength"),
        (DAV, "getlastmodified"),
        (CS, "getctag"),
        (CS, "me-card"),
        (CARDDAV, "addressbook-description"),
        (CARDDAV, "supported-address-data"),
        (CARDDAV, "max-resource-size"),
        (CARDDAV, "supported-collation-set"),
    ];
    CANDIDATES
        .iter()
        .filter(|(ns, n)| value(me, res, ns, n).is_some())
        .map(|(ns, n)| name(ns, n))
        .collect()
}

// --- address-data ---------------------------------------------------------

/// What an `R:address-data` element asks for.
#[derive(Clone, Debug, Default)]
struct AddressData {
    wanted: bool,
    version: Option<Version>,
    /// `R:prop` children: names, and whether `novalue="yes"`.
    props: Option<Vec<(String, bool)>>,
}

impl AddressData {
    fn of(prop: Option<&Element>) -> DavResult<AddressData> {
        let Some(data) = prop.and_then(|p| p.child(CARDDAV, "address-data")) else {
            return Ok(AddressData::default());
        };
        if let Some(ct) = data.attr("content-type")
            && !ct.trim().eq_ignore_ascii_case("text/vcard")
        {
            return Err(DavError::forbidden("<R:supported-address-data/>"));
        }
        let version = match data.attr("version") {
            None => None,
            Some(v) => Some(
                Version::parse(v)
                    .ok_or_else(|| DavError::forbidden("<R:supported-address-data/>"))?,
            ),
        };
        let props = if data.child(CARDDAV, "allprop").is_some() {
            None
        } else {
            let list: Vec<(String, bool)> = data
                .children_named(CARDDAV, "prop")
                .filter_map(|p| {
                    let name = p.attr("name")?.trim().to_ascii_uppercase();
                    let novalue = p
                        .attr("novalue")
                        .is_some_and(|v| v.eq_ignore_ascii_case("yes"));
                    Some((name, novalue))
                })
                .collect();
            (!list.is_empty()).then_some(list)
        };
        Ok(AddressData {
            wanted: true,
            version,
            props,
        })
    }

    /// The card as this request gets it.
    fn render(&self, card: &Card, default: Version) -> String {
        let version = self.version.unwrap_or(default);
        let mut card = if card.version() == version {
            card.clone()
        } else {
            card.converted(version)
        };
        if let Some(props) = &self.props {
            let names: Vec<String> = props.iter().map(|(n, _)| n.clone()).collect();
            card = card.only(&names);
            for line in &mut card.lines {
                if props.iter().any(|(n, novalue)| *novalue && line.is(n)) {
                    line.value.clear();
                }
            }
        }
        card.to_text()
    }
}

// --- content negotiation -----------------------------------------------

/// The version a GET serves (docs/contacts.md 4.7), or `None` for 406.
fn negotiate(accept: Option<&str>, stored: Version) -> Option<Version> {
    let Some(accept) = accept.filter(|a| !a.trim().is_empty()) else {
        return Some(stored);
    };
    // (q, version) of every acceptable range.
    let mut best: Option<(f32, Option<Version>)> = None;
    for range in accept.split(',') {
        let mut parts = range.split(';');
        let media = parts.next().unwrap_or("").trim().to_ascii_lowercase();
        let mut q = 1.0f32;
        let mut version = None;
        for param in parts {
            let Some((k, v)) = param.split_once('=') else {
                continue;
            };
            let v = v.trim().trim_matches('"');
            match k.trim().to_ascii_lowercase().as_str() {
                "q" => q = v.parse().unwrap_or(0.0),
                "version" => version = Version::parse(v),
                _ => {}
            }
        }
        let acceptable = matches!(
            media.as_str(),
            "text/vcard" | "text/x-vcard" | "text/directory" | "text/*" | "*/*"
        );
        if !acceptable || q <= 0.0 {
            continue;
        }
        let better = match best {
            None => true,
            Some((bq, bv)) => q > bq || (q == bq && bv != Some(stored) && version == Some(stored)),
        };
        if better {
            best = Some((q, version));
        }
    }
    best.map(|(_, v)| v.unwrap_or(stored))
}

fn is_vcard_type(content_type: &str) -> bool {
    let media = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        media.as_str(),
        "text/vcard" | "text/x-vcard" | "text/directory"
    )
}

// --- query filters ------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Collation {
    Octet,
    Ascii,
    Unicode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MatchType {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
}

#[derive(Clone, Debug)]
struct TextMatch {
    text: String,
    collation: Collation,
    kind: MatchType,
    negate: bool,
}

impl TextMatch {
    fn of(element: &Element) -> DavResult<TextMatch> {
        let collation = match element.attr("collation").unwrap_or("i;unicode-casemap") {
            "i;octet" => Collation::Octet,
            "i;ascii-casemap" => Collation::Ascii,
            "i;unicode-casemap" => Collation::Unicode,
            _ => return Err(DavError::forbidden("<R:supported-collation/>")),
        };
        let kind = match element.attr("match-type").unwrap_or("contains") {
            "equals" => MatchType::Equals,
            "contains" => MatchType::Contains,
            "starts-with" => MatchType::StartsWith,
            "ends-with" => MatchType::EndsWith,
            _ => return Err(DavError::forbidden("<R:supported-filter/>")),
        };
        Ok(TextMatch {
            text: element.text.clone(),
            collation,
            kind,
            negate: element
                .attr("negate-condition")
                .is_some_and(|v| v.eq_ignore_ascii_case("yes")),
        })
    }

    fn fold(&self, text: &str) -> String {
        match self.collation {
            Collation::Octet => text.to_owned(),
            Collation::Ascii => text.to_ascii_lowercase(),
            Collation::Unicode => rp_vcard::fold(text),
        }
    }

    fn matches(&self, value: &str) -> bool {
        let (value, needle) = (self.fold(value), self.fold(&self.text));
        let hit = match self.kind {
            MatchType::Equals => value == needle,
            MatchType::Contains => value.contains(&needle),
            MatchType::StartsWith => value.starts_with(&needle),
            MatchType::EndsWith => value.ends_with(&needle),
        };
        hit != self.negate
    }
}

#[derive(Clone, Debug)]
struct ParamFilter {
    name: String,
    not_defined: bool,
    text: Option<TextMatch>,
}

#[derive(Clone, Debug)]
struct PropFilter {
    name: String,
    all: bool,
    not_defined: bool,
    texts: Vec<TextMatch>,
    params: Vec<ParamFilter>,
}

#[derive(Clone, Debug, Default)]
struct QueryFilter {
    all: bool,
    props: Vec<PropFilter>,
}

fn is_allof(element: &Element) -> bool {
    element.attr("test").is_some_and(|t| t == "allof")
}

impl QueryFilter {
    fn of(filter: Option<&Element>) -> DavResult<QueryFilter> {
        let Some(filter) = filter else {
            return Ok(QueryFilter::default());
        };
        let mut out = QueryFilter {
            all: is_allof(filter),
            props: Vec::new(),
        };
        for pf in filter.children_named(CARDDAV, "prop-filter") {
            let name = pf
                .attr("name")
                .ok_or_else(DavError::bad_request)?
                .trim()
                .to_ascii_uppercase();
            let mut params = Vec::new();
            for param in pf.children_named(CARDDAV, "param-filter") {
                params.push(ParamFilter {
                    name: param
                        .attr("name")
                        .ok_or_else(DavError::bad_request)?
                        .trim()
                        .to_ascii_uppercase(),
                    not_defined: param.child(CARDDAV, "is-not-defined").is_some(),
                    text: param
                        .child(CARDDAV, "text-match")
                        .map(TextMatch::of)
                        .transpose()?,
                });
            }
            out.props.push(PropFilter {
                name,
                all: is_allof(pf),
                not_defined: pf.child(CARDDAV, "is-not-defined").is_some(),
                texts: pf
                    .children_named(CARDDAV, "text-match")
                    .map(TextMatch::of)
                    .collect::<DavResult<_>>()?,
                params,
            });
        }
        Ok(out)
    }

    fn matches(&self, card: &Card) -> bool {
        if self.props.is_empty() {
            return true;
        }
        let each = self.props.iter().map(|p| p.matches(card));
        if self.all {
            each.into_iter().all(|m| m)
        } else {
            each.into_iter().any(|m| m)
        }
    }

    /// Some text-match of at least `n` characters that is not negated.
    fn has_text(&self, n: usize) -> bool {
        self.props.iter().any(|p| {
            p.texts
                .iter()
                .chain(p.params.iter().filter_map(|x| x.text.as_ref()))
                .any(|t| !t.negate && t.text.trim().chars().count() >= n)
        })
    }

    /// A word-prefix search whose results include every card the filter
    /// matches, when there is one (docs/contacts.md 4.5).
    fn pushdown(&self) -> Option<String> {
        if !self.all && self.props.len() != 1 {
            return None;
        }
        self.props.iter().find_map(|p| {
            let indexed = matches!(p.name.as_str(), "FN" | "N" | "NICKNAME" | "EMAIL" | "ORG");
            let required = p.all || (p.texts.len() == 1 && p.params.is_empty());
            if !indexed || p.not_defined || !required {
                return None;
            }
            p.texts.iter().find_map(|t| {
                let usable = !t.negate
                    && matches!(t.kind, MatchType::Equals | MatchType::StartsWith)
                    && rp_vcard::fold(t.text.trim()).chars().count() >= 3;
                usable.then(|| t.text.clone())
            })
        })
    }

    /// The directory filter that finds candidates (the exact filter is
    /// then checked on the generated cards).
    fn directory(&self) -> rp_contacts::Filter {
        use rp_contacts::{Field, Filter};
        let props: Vec<Filter> = self
            .props
            .iter()
            .map(|p| {
                let fields: Vec<Field> = match p.name.as_str() {
                    "FN" => vec![Field::Name],
                    "N" => vec![Field::Name, Field::GivenName, Field::Surname],
                    "EMAIL" => vec![Field::Email],
                    "TEL" => vec![Field::Phone],
                    "ORG" => vec![Field::Department],
                    "TITLE" => vec![Field::Title],
                    "UID" => vec![Field::Uid],
                    _ => vec![],
                };
                let present = Filter::Or(fields.iter().map(|f| Filter::Present(*f)).collect());
                if p.not_defined {
                    return Filter::Not(Box::new(present));
                }
                let mut tests: Vec<Filter> = p
                    .texts
                    .iter()
                    .map(|t| {
                        let text = t.text.clone();
                        let each = fields
                            .iter()
                            .map(|f| match t.kind {
                                MatchType::Equals => Filter::Equals(*f, text.clone()),
                                MatchType::StartsWith => Filter::Prefix(*f, text.clone()),
                                _ => Filter::Contains(*f, text.clone()),
                            })
                            .collect();
                        let any = Filter::Or(each);
                        if t.negate {
                            Filter::Not(Box::new(any))
                        } else {
                            any
                        }
                    })
                    .collect();
                if !p.params.is_empty() {
                    tests.push(present.clone());
                }
                match (tests.is_empty(), p.all) {
                    (true, _) => present,
                    (false, true) => Filter::And(tests),
                    (false, false) => Filter::Or(tests),
                }
            })
            .collect();
        if props.is_empty() {
            Filter::Text(String::new())
        } else if self.all {
            Filter::And(props)
        } else {
            Filter::Or(props)
        }
    }
}

impl PropFilter {
    fn matches(&self, card: &Card) -> bool {
        let lines: Vec<&rp_vcard::Line> = card.props(&self.name).collect();
        if self.not_defined {
            return lines.is_empty();
        }
        if lines.is_empty() {
            return false;
        }
        let mut tests: Vec<bool> = Vec::new();
        for t in &self.texts {
            tests.push(lines.iter().any(|l| t.matches(&l.text())));
        }
        for p in &self.params {
            tests.push(lines.iter().any(|l| {
                let values = l.param_values(&p.name);
                if p.not_defined {
                    return values.is_empty();
                }
                match &p.text {
                    None => !values.is_empty(),
                    Some(t) => values.iter().any(|v| t.matches(v)),
                }
            }));
        }
        if tests.is_empty() {
            return true;
        }
        if self.all {
            tests.iter().all(|t| *t)
        } else {
            tests.iter().any(|t| *t)
        }
    }
}

// --- the request ------------------------------------------------------

fn not_found() -> DavError {
    DavError::Status(StatusCode::NOT_FOUND)
}

impl Ctx<'_> {
    /// The general mapping of section 4.9.
    pub(crate) fn fail_contacts(&self, error: ContactsError) -> DavError {
        match error {
            ContactsError::NotFound => not_found(),
            ContactsError::Forbidden => DavError::need_privileges(self.path, "write"),
            ContactsError::PreconditionFailed => DavError::Status(StatusCode::PRECONDITION_FAILED),
            ContactsError::Invalid(error) => {
                DavError::forbidden(&format!("<R:{}/>", error.precondition()))
            }
            ContactsError::Refused(why) => match why {
                Refusal::UidConflict { .. } | Refusal::UidChanged => {
                    DavError::forbidden("<R:no-uid-conflict/>")
                }
                Refusal::TooLarge => DavError::forbidden("<R:max-resource-size/>"),
                Refusal::TooManyMembers => DavError::forbidden("<R:valid-address-data/>"),
                Refusal::TooManyCards | Refusal::TooManyBooks => {
                    DavError::forbidden("<D:quota-not-exceeded/>")
                }
                Refusal::FilterTooBroad => DavError::forbidden("<R:supported-filter/>"),
                Refusal::ReadOnlyDirectory => DavError::need_privileges(self.path, "write"),
                _ => DavError::Status(StatusCode::FORBIDDEN),
            },
            ContactsError::Store(error) => DavError::Server(error.to_string()),
            ContactsError::Blob(error) => DavError::Server(error.to_string()),
        }
    }

    fn dir_view(&self) -> View {
        View::Authenticated {
            org: self.me.org_id,
            viewer: self.me.id,
        }
    }

    /// The href of the caller's own directory card, when it is visible.
    pub(crate) async fn principal_address(&self) -> DavResult<Option<String>> {
        let Some(contacts) = self.contacts else {
            return Ok(None);
        };
        let entry = contacts
            .directory()
            .entry_of(&self.dir_view(), self.me.id)
            .await
            .map_err(|e| self.fail_contacts(e))?;
        Ok(entry.map(|e| path::gateway_card(&e.resource_name())))
    }

    fn book_of_view(&self, view: BookView) -> Book {
        let collection = if view.owner == self.me.id {
            BookCollection::Own(view.slug.clone())
        } else {
            BookCollection::Shared {
                owner: view.owner,
                id: view.id,
            }
        };
        Book {
            href: path::book(self.me.id, &collection),
            view,
        }
    }

    /// A book of the caller's home; `None` when there is none at that name.
    async fn book_at(
        &self,
        home_of: rp_contacts::AccountId,
        collection: &BookCollection,
    ) -> DavResult<Option<Book>> {
        if home_of != self.me.id {
            return Ok(None);
        }
        let contacts = self.cons()?;
        let view = match collection {
            BookCollection::Own(slug) => match contacts.book_by_slug(&self.actor_c(), slug).await {
                Ok(view) => Some(view),
                Err(ContactsError::NotFound) => None,
                Err(e) => return Err(self.fail_contacts(e)),
            },
            BookCollection::Shared { owner, id } if *owner != self.me.id => {
                match contacts.book(&self.actor_c(), *owner, *id).await {
                    Ok(view) if view.is_subscribed => Some(view),
                    Ok(_) | Err(ContactsError::NotFound) => None,
                    Err(e) => return Err(self.fail_contacts(e)),
                }
            }
            _ => None,
        };
        Ok(view.map(|v| self.book_of_view(v)))
    }

    fn actor_c(&self) -> rp_contacts::Actor<'_> {
        rp_contacts::Actor::new(self.me)
    }

    /// The books of the home in listing order: the default first, then the
    /// other own books by order, then shared books.
    async fn home_books(&self) -> DavResult<Vec<Book>> {
        let views = self
            .cons()?
            .books(&self.actor_c())
            .await
            .map_err(|e| self.fail_contacts(e))?;
        let mut own: Vec<BookView> = views
            .iter()
            .filter(|v| v.access == Access::Owner)
            .cloned()
            .collect();
        own.sort_by_key(|v| (!v.is_default, v.sort_order, v.id));
        let mut shared: Vec<BookView> = views
            .into_iter()
            .filter(|v| v.access != Access::Owner && v.is_subscribed)
            .collect();
        shared.sort_by_key(|v| (v.sort_order, v.owner.to_string(), v.id));
        Ok(own
            .into_iter()
            .chain(shared)
            .map(|v| self.book_of_view(v))
            .collect())
    }

    async fn directory_res(&self, gateway: bool) -> DavResult<Res> {
        let org = self.me.org_id;
        let (seq, _) = self
            .cons()?
            .directory()
            .state(org)
            .await
            .map_err(|e| self.fail_contacts(e))?;
        Ok(Res::Directory { org, seq, gateway })
    }

    fn directory_in_home(&self) -> DavResult<()> {
        if self.cons()?.config().dav_directory {
            Ok(())
        } else {
            Err(not_found())
        }
    }

    async fn me_card_href(&self) -> DavResult<Option<String>> {
        let contacts = self.cons()?;
        let Some(meta) = contacts
            .me_card(&self.actor_c())
            .await
            .map_err(|e| self.fail_contacts(e))?
        else {
            return Ok(None);
        };
        let book = contacts
            .book(&self.actor_c(), self.me.id, meta.book)
            .await
            .map_err(|e| self.fail_contacts(e))?;
        Ok(Some(format!(
            "{}{}",
            self.book_of_view(book).href,
            path::encode(&meta.resource_name)
        )))
    }

    fn card_res(book: &Book, stored: StoredCard, data: &AddressData) -> (String, Resource) {
        let href = format!("{}{}", book.href, path::encode(&stored.meta.resource_name));
        let text = data
            .wanted
            .then(|| data.render(&stored.card, stored.meta.version));
        (
            href,
            Resource::Contacts(Res::Card {
                book: book.clone(),
                meta: stored.meta,
                text,
            }),
        )
    }

    async fn entry_res(&self, entry: Entry, data: &AddressData) -> DavResult<Resource> {
        let text = if data.wanted {
            Some(self.render_entry(&entry, data).await?)
        } else {
            None
        };
        Ok(Resource::Contacts(Res::DirectoryCard { entry, text }))
    }

    async fn entry_card(&self, entry: &Entry, version: Version) -> DavResult<Card> {
        let directory = self.cons()?.directory();
        let keys = if entry.has_keys {
            directory
                .keys(self.me.org_id, entry.id)
                .await
                .map_err(|e| self.fail_contacts(e))?
        } else {
            Vec::new()
        };
        Ok(directory.card(entry, &keys, version))
    }

    async fn render_entry(&self, entry: &Entry, data: &AddressData) -> DavResult<String> {
        let card = self
            .entry_card(entry, data.version.unwrap_or(Version::V3))
            .await?;
        Ok(data.render(&card, card.version()))
    }

    /// Every card of a book, loaded, in name order.
    async fn all_cards(&self, book: &Book) -> DavResult<Vec<StoredCard>> {
        let contacts = self.cons()?;
        let metas = contacts
            .list(&self.actor_c(), book.view.owner, book.view.id)
            .await
            .map_err(|e| self.fail_contacts(e))?;
        let names: Vec<String> = metas.iter().map(|m| m.resource_name.clone()).collect();
        let mut out = Vec::new();
        for chunk in names.chunks(500) {
            out.extend(
                contacts
                    .cards_by_names(&self.actor_c(), book.view.owner, book.view.id, chunk)
                    .await
                    .map_err(|e| self.fail_contacts(e))?,
            );
        }
        out.sort_by(|a, b| a.meta.resource_name.cmp(&b.meta.resource_name));
        Ok(out)
    }

    /// Every visible directory entry, in sort order.
    async fn all_entries(&self) -> DavResult<Vec<Entry>> {
        let directory = self.cons()?.directory();
        let view = self.dir_view();
        let mut out = Vec::new();
        loop {
            let (page, total) = directory
                .window(&view, rp_contacts::SortBy::Given, out.len() as u64, 1_000)
                .await
                .map_err(|e| self.fail_contacts(e))?;
            let done = page.is_empty();
            out.extend(page);
            if done || out.len() as u64 >= total {
                return Ok(out);
            }
        }
    }

    // --- methods ----------------------------------------------------------

    pub(crate) async fn carddav(
        &self,
        method: &Method,
        body: Bytes,
        target: Path,
    ) -> DavResult<Response> {
        self.cons()?;
        match method.as_str() {
            "PROPFIND" => self.card_propfind(&body, target).await,
            "PROPPATCH" => self.card_proppatch(&body, target).await,
            "MKCOL" => self.card_mkcol(&body, target).await,
            "GET" => self.card_get(false, target).await,
            "HEAD" => self.card_get(true, target).await,
            "PUT" => self.card_put(&body, target).await,
            "DELETE" => self.card_delete(target).await,
            "MOVE" => self.card_move(target).await,
            "REPORT" => self.card_report(&body, target).await,
            "MKCALENDAR" => Err(DavError::Status(StatusCode::FORBIDDEN)),
            _ => Err(DavError::Status(StatusCode::METHOD_NOT_ALLOWED)),
        }
    }

    async fn card_propfind(&self, body: &Bytes, target: Path) -> DavResult<Response> {
        let depth = self.depth()?;
        let root = parse_body(body)?;
        let (want, prop) = match &root {
            None => (Want::AllProp(Vec::new()), None),
            Some(root) if root.is(DAV, "propfind") => {
                if let Some(prop) = root.child(DAV, "prop") {
                    (Want::of(prop), Some(prop))
                } else if root.child(DAV, "propname").is_some() {
                    (Want::PropName, None)
                } else if root.child(DAV, "allprop").is_some() {
                    (Want::AllProp(Vec::new()), None)
                } else {
                    return Err(DavError::bad_request());
                }
            }
            Some(_) => return Err(DavError::bad_request()),
        };
        let data = AddressData::of(prop)?;
        let contacts = self.cons()?;
        let mut out: Vec<(String, Resource)> = Vec::new();
        match target {
            Path::AddressbooksRoot => {
                out.push((path::ADDRESSBOOKS.to_owned(), Resource::Contacts(Res::Root)));
                if depth == 1 {
                    out.push((
                        path::book_home(self.me.id),
                        Resource::Contacts(Res::Home {
                            me_card: self.me_card_href().await?,
                        }),
                    ));
                }
            }
            Path::BookHome(account) => {
                self.own(account)?;
                out.push((
                    path::book_home(account),
                    Resource::Contacts(Res::Home {
                        me_card: self.me_card_href().await?,
                    }),
                ));
                if depth == 1 {
                    for book in self.home_books().await? {
                        out.push((book.href.clone(), Resource::Contacts(Res::Book(book))));
                    }
                    if contacts.config().dav_directory {
                        out.push((
                            path::book(account, &BookCollection::Directory),
                            Resource::Contacts(self.directory_res(false).await?),
                        ));
                    }
                }
            }
            Path::Book(account, BookCollection::Directory) => {
                self.own(account)?;
                self.directory_in_home()?;
                let href = path::book(account, &BookCollection::Directory);
                out.push((
                    href.clone(),
                    Resource::Contacts(self.directory_res(false).await?),
                ));
                if depth == 1 {
                    for entry in self.all_entries().await? {
                        let child = format!("{href}{}", path::encode(&entry.resource_name()));
                        out.push((child, self.entry_res(entry, &data).await?));
                    }
                }
            }
            Path::Book(account, collection) => {
                let book = self
                    .book_at(account, &collection)
                    .await?
                    .ok_or_else(not_found)?;
                out.push((
                    book.href.clone(),
                    Resource::Contacts(Res::Book(book.clone())),
                ));
                if depth == 1 {
                    if data.wanted {
                        for stored in self.all_cards(&book).await? {
                            out.push(Self::card_res(&book, stored, &data));
                        }
                    } else {
                        let metas = contacts
                            .list(&self.actor_c(), book.view.owner, book.view.id)
                            .await
                            .map_err(|e| self.fail_contacts(e))?;
                        for meta in metas {
                            let href =
                                format!("{}{}", book.href, path::encode(&meta.resource_name));
                            out.push((
                                href,
                                Resource::Contacts(Res::Card {
                                    book: book.clone(),
                                    meta,
                                    text: None,
                                }),
                            ));
                        }
                    }
                }
            }
            Path::Card(account, BookCollection::Directory, name) => {
                self.own(account)?;
                self.directory_in_home()?;
                let entry = self.entry_named(&name).await?.ok_or_else(not_found)?;
                let href = path::card(account, &BookCollection::Directory, &name);
                out.push((href, self.entry_res(entry, &data).await?));
            }
            Path::Card(account, collection, name) => {
                let book = self
                    .book_at(account, &collection)
                    .await?
                    .ok_or_else(not_found)?;
                let stored = contacts
                    .card_by_name(&self.actor_c(), book.view.owner, book.view.id, &name)
                    .await
                    .map_err(|e| self.fail_contacts(e))?;
                out.push(Self::card_res(&book, stored, &data));
            }
            Path::Gateway => {
                // The draft's "SHOULD disallow enumeration": no members.
                out.push((
                    path::GATEWAY.to_owned(),
                    Resource::Contacts(self.directory_res(true).await?),
                ));
            }
            Path::GatewayCard(name) => {
                let entry = self.entry_named(&name).await?.ok_or_else(not_found)?;
                out.push((
                    path::gateway_card(&name),
                    self.entry_res(entry, &data).await?,
                ));
            }
            _ => return Err(not_found()),
        }
        let responses: String = out
            .iter()
            .map(|(href, resource)| prop_response(self, href, resource, &want))
            .collect();
        Ok(multistatus(&responses, ""))
    }

    async fn entry_named(&self, name: &str) -> DavResult<Option<Entry>> {
        let found = self
            .cons()?
            .directory()
            .entries_by_resource(&self.dir_view(), &[name.to_owned()])
            .await
            .map_err(|e| self.fail_contacts(e))?;
        Ok(found.into_iter().next())
    }

    async fn card_proppatch(&self, body: &Bytes, target: Path) -> DavResult<Response> {
        let root = parse_body(body)?.ok_or_else(DavError::bad_request)?;
        if !root.is(DAV, "propertyupdate") {
            return Err(DavError::bad_request());
        }
        let mut updates: Vec<(&Element, bool)> = Vec::new();
        for action in &root.children {
            let set = action.is(DAV, "set");
            if !set && !action.is(DAV, "remove") {
                continue;
            }
            for prop in action.children_named(DAV, "prop") {
                for p in &prop.children {
                    updates.push((p, set));
                }
            }
        }
        let contacts = self.cons()?;
        let mut ok: Vec<&Element> = Vec::new();
        let mut refused: Vec<&Element> = Vec::new();
        match &target {
            Path::Book(account, collection) if *collection != BookCollection::Directory => {
                let book = self
                    .book_at(*account, collection)
                    .await?
                    .ok_or_else(not_found)?;
                let owner = book.view.access == Access::Owner;
                let mut change = BookChange::default();
                for (p, set) in &updates {
                    let text = p.text();
                    let accepted = match (p.ns.as_str(), p.name.as_str(), set) {
                        (DAV, "displayname", true) if !text.is_empty() => {
                            change.name = Some(Some(text.to_owned()));
                            true
                        }
                        (DAV, "displayname", false) if !owner => {
                            change.name = Some(None);
                            true
                        }
                        (CARDDAV, "addressbook-description", set) if owner => {
                            change.description = Some(set.then(|| text.to_owned()));
                            true
                        }
                        _ => false,
                    };
                    if accepted {
                        ok.push(p)
                    } else {
                        refused.push(p)
                    }
                }
                if !ok.is_empty()
                    && let Err(error) = contacts
                        .update_book(&self.actor_c(), book.view.owner, book.view.id, change)
                        .await
                {
                    match error {
                        ContactsError::Forbidden | ContactsError::Refused(_) => {
                            refused.append(&mut ok)
                        }
                        other => return Err(self.fail_contacts(other)),
                    }
                }
            }
            Path::BookHome(account) => {
                self.own(*account)?;
                for (p, set) in &updates {
                    let mut accepted = false;
                    if p.is(CS, "me-card") {
                        let target = p.child(DAV, "href").map(Element::text).unwrap_or("");
                        if !*set || target.is_empty() {
                            contacts
                                .set_me_card(&self.actor_c(), None)
                                .await
                                .map_err(|e| self.fail_contacts(e))?;
                            accepted = true;
                        } else if let Some(Path::Card(home, collection, name)) =
                            Path::parse(path::path_of(target))
                            && let Some(book) = self.book_at(home, &collection).await?
                            && book.view.access == Access::Owner
                            && let Ok(card) = contacts
                                .card_by_name(&self.actor_c(), book.view.owner, book.view.id, &name)
                                .await
                        {
                            contacts
                                .set_me_card(&self.actor_c(), Some(card.meta.id))
                                .await
                                .map_err(|e| self.fail_contacts(e))?;
                            accepted = true;
                        }
                    }
                    if accepted {
                        ok.push(p)
                    } else {
                        refused.push(p)
                    }
                }
            }
            Path::Card(account, ..) | Path::Book(account, _) => {
                self.own(*account)?;
                refused = updates.iter().map(|(p, _)| *p).collect();
            }
            _ => refused = updates.iter().map(|(p, _)| *p).collect(),
        }
        let mut response = format!("<D:response>{}", xml::href(self.path));
        for (props, code) in [(ok, StatusCode::OK), (refused, StatusCode::FORBIDDEN)] {
            if props.is_empty() {
                continue;
            }
            let inner: String = props
                .iter()
                .map(|p| xml::element(&p.ns, &p.name, ""))
                .collect();
            response.push_str(&format!(
                "<D:propstat><D:prop>{inner}</D:prop><D:status>{}</D:status></D:propstat>",
                status_line(code)
            ));
        }
        response.push_str("</D:response>");
        Ok(multistatus(&response, ""))
    }

    /// Extended MKCOL (RFC 5689) of an address book.
    async fn card_mkcol(&self, body: &Bytes, target: Path) -> DavResult<Response> {
        let (account, slug) = match target {
            Path::Book(account, BookCollection::Own(slug)) => (account, slug),
            Path::Card(..) => return Err(DavError::Status(StatusCode::CONFLICT)),
            Path::Book(account, _) => {
                self.own(account)?;
                return Err(DavError::Status(StatusCode::FORBIDDEN));
            }
            _ => return Err(DavError::Status(StatusCode::METHOD_NOT_ALLOWED)),
        };
        self.own(account)?;
        if self
            .book_at(account, &BookCollection::Own(slug.clone()))
            .await?
            .is_some()
        {
            return Err(DavError::Status(StatusCode::METHOD_NOT_ALLOWED));
        }
        if !rp_contacts::valid_slug(&slug) {
            return Err(DavError::Status(StatusCode::FORBIDDEN));
        }
        let mut props: Vec<&Element> = Vec::new();
        let root = parse_body(body)?;
        if let Some(root) = &root {
            if !root.is(DAV, "mkcol") {
                return Err(DavError::bad_request());
            }
            for set in root.children_named(DAV, "set") {
                for prop in set.children_named(DAV, "prop") {
                    props.extend(prop.children.iter());
                }
            }
        }
        let is_book = props
            .iter()
            .any(|p| p.is(DAV, "resourcetype") && p.child(CARDDAV, "addressbook").is_some());
        if !is_book {
            // A plain collection is not something this server keeps.
            return Err(DavError::forbidden("<D:valid-resourcetype/>"));
        }
        let mut new = NewBook::named(&slug);
        new.slug = Some(slug);
        for p in &props {
            if p.is(DAV, "displayname") && !p.text().is_empty() {
                new.name = p.text().to_owned();
            } else if p.is(CARDDAV, "addressbook-description") {
                new.description = Some(p.text().to_owned());
            }
        }
        self.cons()?
            .create_book(&self.actor_c(), new)
            .await
            .map_err(|e| self.fail_contacts(e))?;
        Ok((StatusCode::CREATED, [(header::CONTENT_LENGTH, "0")]).into_response())
    }

    async fn card_get(&self, head: bool, target: Path) -> DavResult<Response> {
        let accept = self.header("accept");
        let (text, etag, updated) = match target {
            Path::Card(account, BookCollection::Directory, name) => {
                self.own(account)?;
                self.directory_in_home()?;
                let entry = self.entry_named(&name).await?.ok_or_else(not_found)?;
                self.entry_get(&entry, accept).await?
            }
            Path::GatewayCard(name) => {
                let entry = self.entry_named(&name).await?.ok_or_else(not_found)?;
                self.entry_get(&entry, accept).await?
            }
            Path::Card(account, collection, name) => {
                let book = self
                    .book_at(account, &collection)
                    .await?
                    .ok_or_else(not_found)?;
                let stored = self
                    .cons()?
                    .card_by_name(&self.actor_c(), book.view.owner, book.view.id, &name)
                    .await
                    .map_err(|e| self.fail_contacts(e))?;
                let version = negotiate(accept, stored.meta.version)
                    .ok_or(DavError::Status(StatusCode::NOT_ACCEPTABLE))?;
                let text = if version == stored.card.version() {
                    stored.card.to_text()
                } else {
                    stored.card.converted(version).to_text()
                };
                (text, stored.meta.etag(), stored.meta.updated_at)
            }
            Path::Book(..) | Path::BookHome(_) | Path::Gateway | Path::AddressbooksRoot => {
                return Err(DavError::Status(StatusCode::METHOD_NOT_ALLOWED));
            }
            _ => return Err(not_found()),
        };
        if let Some(tags) = self.header("if-none-match")
            && (tags == "*" || tags.split(',').any(|t| t.trim() == etag))
        {
            return Ok((StatusCode::NOT_MODIFIED, [(header::ETAG, etag)]).into_response());
        }
        let length = text.len().to_string();
        let mut response = (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, VCARD_TYPE.to_owned()),
                (header::ETAG, etag),
                (header::LAST_MODIFIED, props::http_date(updated)),
                (header::CONTENT_LENGTH, length),
            ],
            if head {
                Body::empty()
            } else {
                Body::from(text)
            },
        )
            .into_response();
        response
            .headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Accept"));
        Ok(response)
    }

    async fn entry_get(
        &self,
        entry: &Entry,
        accept: Option<&str>,
    ) -> DavResult<(String, String, i64)> {
        let version =
            negotiate(accept, Version::V3).ok_or(DavError::Status(StatusCode::NOT_ACCEPTABLE))?;
        let card = self.entry_card(entry, version).await?;
        Ok((card.to_text(), entry.etag(), entry.updated_at))
    }

    fn card_precondition(&self) -> Precondition {
        if self.header("if-none-match") == Some("*") {
            Precondition::IfNoneMatch
        } else if let Some(tag) = self.header("if-match") {
            Precondition::IfMatch(tag.to_owned())
        } else {
            Precondition::None
        }
    }

    /// The `no-uid-conflict` error with the href of the card holding the
    /// UID, when the caller can address it.
    async fn uid_conflict(&self, owner: rp_contacts::AccountId, existing: &str) -> DavError {
        let mut inner = String::new();
        if let (Ok(contacts), Ok(id)) = (self.cons(), existing.parse::<i64>())
            && let Ok(card) = contacts.card(&self.actor_c(), owner, id).await
            && let Ok(book) = contacts.book(&self.actor_c(), owner, card.meta.book).await
        {
            let book = self.book_of_view(book);
            inner = xml::href(&format!(
                "{}{}",
                book.href,
                path::encode(&card.meta.resource_name)
            ));
        }
        DavError::forbidden(&format!("<R:no-uid-conflict>{inner}</R:no-uid-conflict>"))
    }

    async fn card_put(&self, body: &Bytes, target: Path) -> DavResult<Response> {
        let (account, collection, name) = match target {
            Path::Card(account, collection, name) => (account, collection, name),
            Path::GatewayCard(_) | Path::Gateway => {
                return Err(DavError::need_privileges(self.path, "write"));
            }
            Path::Book(..) | Path::BookHome(_) => {
                return Err(DavError::Status(StatusCode::METHOD_NOT_ALLOWED));
            }
            _ => return Err(not_found()),
        };
        self.own(account)?;
        if collection == BookCollection::Directory {
            return Err(DavError::need_privileges(self.path, "write"));
        }
        if let Some(ct) = self.header("content-type")
            && !is_vcard_type(ct)
        {
            return Err(DavError::Condition(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "<R:supported-address-data/>".into(),
            ));
        }
        let book = self
            .book_at(account, &collection)
            .await?
            .ok_or(DavError::Status(StatusCode::CONFLICT))?;
        let text = std::str::from_utf8(body)
            .map_err(|_| DavError::forbidden("<R:valid-address-data/>"))?;
        let normalized = normalize(text);
        let card = rp_vcard::parse(&normalized, &Limits::STORED)
            .map_err(|e| self.fail_contacts(e.into()))?;
        let stored_text = card.to_text();
        let result = self
            .cons()?
            .put(
                &self.actor_c(),
                book.view.owner,
                book.view.id,
                &name,
                card,
                self.card_precondition(),
            )
            .await;
        let put = match result {
            Ok(put) => put,
            Err(ContactsError::Refused(Refusal::UidConflict { existing })) => {
                return Err(self.uid_conflict(book.view.owner, &existing).await);
            }
            Err(ContactsError::Refused(Refusal::UidChanged)) => {
                return Err(DavError::forbidden(&format!(
                    "<R:no-uid-conflict>{}</R:no-uid-conflict>",
                    xml::href(self.path)
                )));
            }
            Err(e) => return Err(self.fail_contacts(e)),
        };
        let code = if put.created {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        };
        let mut response = (code, [(header::CONTENT_LENGTH, "0")]).into_response();
        // An ETag only when what we store is byte for byte what came in.
        if stored_text == normalized
            && let Ok(value) = HeaderValue::from_str(&put.meta.etag())
        {
            response.headers_mut().insert(header::ETAG, value);
        }
        Ok(response)
    }

    async fn card_delete(&self, target: Path) -> DavResult<Response> {
        let contacts = self.cons()?;
        match target {
            Path::Card(account, BookCollection::Directory, _)
            | Path::Book(account, BookCollection::Directory) => {
                self.own(account)?;
                Err(DavError::need_privileges(self.path, "unbind"))
            }
            Path::Card(account, collection, name) => {
                let book = self
                    .book_at(account, &collection)
                    .await?
                    .ok_or_else(not_found)?;
                contacts
                    .delete(
                        &self.actor_c(),
                        book.view.owner,
                        book.view.id,
                        &name,
                        self.card_precondition(),
                    )
                    .await
                    .map_err(|e| self.fail_contacts(e))?;
                Ok(StatusCode::NO_CONTENT.into_response())
            }
            Path::Book(account, collection) => {
                let book = self
                    .book_at(account, &collection)
                    .await?
                    .ok_or_else(not_found)?;
                if book.view.access == Access::Owner {
                    contacts
                        .destroy_book(&self.actor_c(), book.view.id, true)
                        .await
                        .map_err(|e| self.fail_contacts(e))?;
                } else {
                    // A sharee's alias: it leaves the sharee's home.
                    contacts
                        .update_book(
                            &self.actor_c(),
                            book.view.owner,
                            book.view.id,
                            BookChange {
                                is_subscribed: Some(false),
                                ..BookChange::default()
                            },
                        )
                        .await
                        .map_err(|e| self.fail_contacts(e))?;
                }
                Ok(StatusCode::NO_CONTENT.into_response())
            }
            Path::BookHome(account) => {
                self.own(account)?;
                Err(DavError::need_privileges(self.path, "unbind"))
            }
            Path::Gateway | Path::GatewayCard(_) => {
                Err(DavError::need_privileges(self.path, "unbind"))
            }
            _ => Err(not_found()),
        }
    }

    async fn card_move(&self, target: Path) -> DavResult<Response> {
        let Path::Card(account, collection, name) = target else {
            return Err(match target {
                Path::Gateway | Path::GatewayCard(_) => {
                    DavError::need_privileges(self.path, "unbind")
                }
                _ => DavError::Status(StatusCode::FORBIDDEN),
            });
        };
        self.own(account)?;
        if collection == BookCollection::Directory {
            return Err(DavError::need_privileges(self.path, "unbind"));
        }
        let destination = self
            .header("destination")
            .ok_or_else(DavError::bad_request)?;
        let Some(Path::Card(home, to_collection, to_name)) =
            Path::parse(path::path_of(destination))
        else {
            return Err(DavError::Status(StatusCode::FORBIDDEN));
        };
        self.own(home)?;
        if to_collection == BookCollection::Directory {
            return Err(DavError::need_privileges(destination, "bind"));
        }
        let from = self
            .book_at(account, &collection)
            .await?
            .ok_or_else(not_found)?;
        let to = self
            .book_at(home, &to_collection)
            .await?
            .ok_or(DavError::Status(StatusCode::CONFLICT))?;
        if from.view.owner != to.view.owner {
            return Err(DavError::Status(StatusCode::FORBIDDEN));
        }
        if from.view.id == to.view.id && name == to_name {
            return Err(DavError::Status(StatusCode::FORBIDDEN));
        }
        self.cons()?
            .move_card(
                &self.actor_c(),
                from.view.owner,
                from.view.id,
                &name,
                to.view.id,
                &to_name,
                self.card_precondition(),
            )
            .await
            .map_err(|e| self.fail_contacts(e))?;
        Ok((StatusCode::CREATED, [(header::CONTENT_LENGTH, "0")]).into_response())
    }

    // --- reports ----------------------------------------------------------

    async fn card_report(&self, body: &Bytes, target: Path) -> DavResult<Response> {
        let text = std::str::from_utf8(body).map_err(|_| DavError::bad_request())?;
        let root = xml::parse(text).map_err(|_| DavError::bad_request())?;
        match (root.ns.as_str(), root.name.as_str()) {
            (CARDDAV, "addressbook-multiget") => self.card_multiget(&root, target).await,
            (CARDDAV, "addressbook-query") => self.card_query(&root, target).await,
            (DAV, "sync-collection") => self.card_sync(&root, target).await,
            _ => Err(DavError::forbidden("<D:supported-report/>")),
        }
    }

    async fn card_multiget(&self, root: &Element, target: Path) -> DavResult<Response> {
        let hrefs: Vec<&str> = root
            .children_named(DAV, "href")
            .map(Element::text)
            .collect();
        if hrefs.len() > MAX_MULTIGET {
            return Err(DavError::forbidden("<D:number-of-matches-within-limits/>"));
        }
        match &target {
            Path::Book(account, collection) => {
                self.own(*account)?;
                if *collection == BookCollection::Directory {
                    self.directory_in_home()?;
                } else {
                    self.book_at(*account, collection)
                        .await?
                        .ok_or_else(not_found)?;
                }
            }
            Path::BookHome(account) => self.own(*account)?,
            Path::Gateway => {}
            _ => return Err(DavError::forbidden("<D:supported-report/>")),
        }
        let prop = root.child(DAV, "prop");
        let want = prop.map(Want::of).unwrap_or(Want::AllProp(Vec::new()));
        let data = AddressData::of(prop)?;
        let contacts = self.cons()?;
        let mut out = String::new();
        for href in hrefs {
            let found: Option<(String, Resource)> = match Path::parse(path::path_of(href)) {
                Some(Path::Card(home, BookCollection::Directory, name)) if home == self.me.id => {
                    match self.entry_named(&name).await? {
                        Some(entry) => Some((href.to_owned(), self.entry_res(entry, &data).await?)),
                        None => None,
                    }
                }
                Some(Path::GatewayCard(name)) => match self.entry_named(&name).await? {
                    Some(entry) => Some((href.to_owned(), self.entry_res(entry, &data).await?)),
                    None => None,
                },
                Some(Path::Card(home, collection, name)) => {
                    match self.book_at(home, &collection).await? {
                        Some(book) => match contacts
                            .card_by_name(&self.actor_c(), book.view.owner, book.view.id, &name)
                            .await
                        {
                            Ok(stored) => {
                                let (_, resource) = Self::card_res(&book, stored, &data);
                                Some((href.to_owned(), resource))
                            }
                            Err(ContactsError::NotFound) => None,
                            Err(e) => return Err(self.fail_contacts(e)),
                        },
                        None => None,
                    }
                }
                _ => None,
            };
            match found {
                Some((href, resource)) => {
                    out.push_str(&prop_response(self, &href, &resource, &want))
                }
                None => out.push_str(&status_response(href, StatusCode::NOT_FOUND)),
            }
        }
        Ok(multistatus(&out, ""))
    }

    async fn card_query(&self, root: &Element, target: Path) -> DavResult<Response> {
        let filter = QueryFilter::of(root.child(CARDDAV, "filter"))?;
        let prop = root.child(DAV, "prop");
        let want = prop.map(Want::of).unwrap_or(Want::AllProp(Vec::new()));
        let data = AddressData::of(prop)?;
        let asked = root
            .child(CARDDAV, "limit")
            .and_then(|l| l.child(CARDDAV, "nresults"))
            .and_then(|n| n.text().parse::<usize>().ok());
        let contacts = self.cons()?;
        let mut out = String::new();
        let mut truncated = false;
        let collection_href: String;
        match target {
            Path::Book(account, BookCollection::Directory) | Path::BookHome(account)
                if matches!(target, Path::Book(..)) =>
            {
                self.own(account)?;
                self.directory_in_home()?;
                collection_href = path::book(account, &BookCollection::Directory);
                let cap = asked.unwrap_or(MAX_QUERY).min(MAX_QUERY);
                let (list, more) = self.directory_query(&filter, cap, &data).await?;
                truncated = more;
                for (entry, resource) in list {
                    let href = format!("{collection_href}{}", path::encode(&entry.resource_name()));
                    out.push_str(&prop_response(self, &href, &resource, &want));
                }
            }
            Path::Gateway => {
                collection_href = path::GATEWAY.to_owned();
                let cap = asked.unwrap_or(MAX_GATEWAY).min(MAX_GATEWAY);
                let (list, more) = self.directory_query(&filter, cap, &data).await?;
                truncated = more;
                for (entry, resource) in list {
                    let href = path::gateway_card(&entry.resource_name());
                    out.push_str(&prop_response(self, &href, &resource, &want));
                }
            }
            Path::Book(account, collection) => {
                let book = self
                    .book_at(account, &collection)
                    .await?
                    .ok_or_else(not_found)?;
                collection_href = book.href.clone();
                let cap = asked.unwrap_or(MAX_QUERY).min(MAX_QUERY);
                let candidates = match filter.pushdown() {
                    Some(text) => {
                        let page = contacts
                            .query(
                                &self.actor_c(),
                                book.view.owner,
                                &CardQuery {
                                    filter: Some(CardFilter::And(vec![
                                        CardFilter::InBook(book.view.id),
                                        CardFilter::Text(text),
                                    ])),
                                    limit: 500,
                                    ..CardQuery::default()
                                },
                            )
                            .await
                            .map_err(|e| self.fail_contacts(e))?;
                        if page.ids.len() >= 500 {
                            self.all_cards(&book).await?
                        } else {
                            let mut cards = contacts
                                .cards(&self.actor_c(), book.view.owner, &page.ids)
                                .await
                                .map_err(|e| self.fail_contacts(e))?;
                            cards.sort_by(|a, b| a.meta.resource_name.cmp(&b.meta.resource_name));
                            cards
                        }
                    }
                    None => self.all_cards(&book).await?,
                };
                let mut count = 0;
                for stored in candidates {
                    if !filter.matches(&stored.card) {
                        continue;
                    }
                    if count == cap {
                        truncated = true;
                        break;
                    }
                    count += 1;
                    let (href, resource) = Self::card_res(&book, stored, &data);
                    out.push_str(&prop_response(self, &href, &resource, &want));
                }
            }
            Path::BookHome(account) => {
                self.own(account)?;
                return Err(DavError::forbidden("<D:supported-report/>"));
            }
            _ => return Err(DavError::forbidden("<D:supported-report/>")),
        }
        if truncated {
            out.push_str(&status_response(
                &collection_href,
                StatusCode::INSUFFICIENT_STORAGE,
            ));
        }
        Ok(multistatus(&out, ""))
    }

    /// Directory entries matching a CardDAV filter, at most `cap`, and
    /// whether more matched.
    async fn directory_query(
        &self,
        filter: &QueryFilter,
        cap: usize,
        data: &AddressData,
    ) -> DavResult<(Vec<(Entry, Resource)>, bool)> {
        if !filter.has_text(2) {
            return Err(DavError::forbidden("<R:supported-filter/>"));
        }
        let page = self
            .cons()?
            .directory()
            .search(
                &self.dir_view(),
                &rp_contacts::Query {
                    filter: filter.directory(),
                    sort: rp_contacts::SortBy::Given,
                    after: None,
                },
                rp_contacts::directory::MAX_RESULTS,
            )
            .await
            .map_err(|e| self.fail_contacts(e))?;
        let mut out = Vec::new();
        let mut more = page.truncated;
        for entry in page.entries {
            let card = self.entry_card(&entry, Version::V3).await?;
            if !filter.matches(&card) {
                continue;
            }
            if out.len() == cap {
                more = true;
                break;
            }
            let resource = self.entry_res(entry.clone(), data).await?;
            out.push((entry, resource));
        }
        Ok((out, more))
    }

    async fn card_sync(&self, root: &Element, target: Path) -> DavResult<Response> {
        let invalid = || DavError::forbidden("<D:valid-sync-token/>");
        if let Some(level) = root.child(DAV, "sync-level")
            && level.text() != "1"
        {
            return Err(DavError::forbidden("<D:number-of-matches-within-limits/>"));
        }
        let token = root
            .child(DAV, "sync-token")
            .map(Element::text)
            .unwrap_or("");
        let limit = root
            .child(DAV, "limit")
            .and_then(|l| l.child(DAV, "nresults"))
            .and_then(|n| n.text().parse::<usize>().ok())
            .unwrap_or(MAX_SYNC_PAGE)
            .clamp(1, MAX_SYNC_PAGE);
        let prop = root.child(DAV, "prop");
        let want = prop
            .map(Want::of)
            .unwrap_or(Want::Props(vec![name(DAV, "getetag")]));
        let data = AddressData::of(prop)?;
        let contacts = self.cons()?;
        let mut out = String::new();
        let (collection_href, next, more) = match target {
            Path::Book(account, BookCollection::Directory) => {
                self.own(account)?;
                self.directory_in_home()?;
                let org = self.me.org_id;
                let (current, floor) = contacts
                    .directory()
                    .state(org)
                    .await
                    .map_err(|e| self.fail_contacts(e))?;
                let since = if token.is_empty() {
                    None
                } else {
                    let rest = token
                        .strip_prefix("urn:rustpost:sync:gal:")
                        .ok_or_else(invalid)?;
                    let (id, seq) = rest.rsplit_once(':').ok_or_else(invalid)?;
                    if id != org.to_string() {
                        return Err(invalid());
                    }
                    let seq = seq.parse::<i64>().map_err(|_| invalid())?;
                    if seq < floor || seq > current {
                        return Err(invalid());
                    }
                    Some(seq)
                };
                let href = path::book(account, &BookCollection::Directory);
                let page = contacts
                    .directory()
                    .changes(&self.dir_view(), since, limit)
                    .await
                    .map_err(|e| self.fail_contacts(e))?;
                for entry in page.changed {
                    let child = format!("{href}{}", path::encode(&entry.resource_name()));
                    let resource = self.entry_res(entry, &data).await?;
                    out.push_str(&prop_response(self, &child, &resource, &want));
                }
                // An entry that was never visible to this client is also
                // reported removed; RFC 6578 lets it ignore that.
                if since.is_some() {
                    for removed in page.removed {
                        let child = format!("{href}{}", path::encode(&removed));
                        out.push_str(&status_response(&child, StatusCode::NOT_FOUND));
                    }
                }
                (href, directory_token(org, page.token), page.more)
            }
            Path::Book(account, collection) => {
                let book = self
                    .book_at(account, &collection)
                    .await?
                    .ok_or_else(not_found)?;
                let since = if token.is_empty() {
                    None
                } else {
                    let rest = token
                        .strip_prefix("urn:rustpost:sync:ab:")
                        .ok_or_else(invalid)?;
                    let (id, seq) = rest.split_once(':').ok_or_else(invalid)?;
                    if id.parse::<i64>().ok() != Some(book.view.id) {
                        return Err(invalid());
                    }
                    let seq = seq.parse::<i64>().map_err(|_| invalid())?;
                    if seq < book.view.tombstone_floor || seq > book.view.modseq {
                        return Err(invalid());
                    }
                    Some(seq)
                };
                let page = contacts
                    .changes(&self.actor_c(), book.view.owner, book.view.id, since, limit)
                    .await
                    .map_err(|e| self.fail_contacts(e))?;
                if data.wanted {
                    let names: Vec<String> = page
                        .changed
                        .iter()
                        .map(|m| m.resource_name.clone())
                        .collect();
                    for chunk in names.chunks(500) {
                        let mut cards = contacts
                            .cards_by_names(&self.actor_c(), book.view.owner, book.view.id, chunk)
                            .await
                            .map_err(|e| self.fail_contacts(e))?;
                        cards.sort_by_key(|c| (c.meta.modseq, c.meta.resource_name.clone()));
                        for stored in cards {
                            let (href, resource) = Self::card_res(&book, stored, &data);
                            out.push_str(&prop_response(self, &href, &resource, &want));
                        }
                    }
                } else {
                    for meta in page.changed {
                        let href = format!("{}{}", book.href, path::encode(&meta.resource_name));
                        let resource = Resource::Contacts(Res::Card {
                            book: book.clone(),
                            meta,
                            text: None,
                        });
                        out.push_str(&prop_response(self, &href, &resource, &want));
                    }
                }
                for removed in page.removed {
                    let href = format!("{}{}", book.href, path::encode(&removed));
                    out.push_str(&status_response(&href, StatusCode::NOT_FOUND));
                }
                let next = format!("urn:rustpost:sync:ab:{}:{}", book.view.id, page.token);
                (book.href.clone(), next, page.more)
            }
            Path::Gateway => return Err(DavError::forbidden("<D:supported-report/>")),
            _ => return Err(DavError::forbidden("<D:supported-report/>")),
        };
        if more {
            out.push_str(&status_response(
                &collection_href,
                StatusCode::INSUFFICIENT_STORAGE,
            ));
        }
        Ok(multistatus(
            &out,
            &format!("<D:sync-token>{}</D:sync-token>", xml::escape(&next)),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation() {
        let v3 = Version::V3;
        let v4 = Version::V4;
        assert_eq!(negotiate(None, v4), Some(v4));
        assert_eq!(negotiate(Some("text/vcard"), v4), Some(v4));
        assert_eq!(negotiate(Some("*/*"), v3), Some(v3));
        assert_eq!(negotiate(Some("text/vcard; version=4.0"), v3), Some(v4));
        assert_eq!(negotiate(Some("text/vcard;version=3.0"), v4), Some(v3));
        assert_eq!(
            negotiate(
                Some("text/vcard;version=3.0;q=0.5, text/vcard;version=4.0"),
                v3
            ),
            Some(v4)
        );
        assert_eq!(
            negotiate(Some("text/vcard;version=3.0, text/vcard;version=4.0"), v4),
            Some(v4)
        );
        assert_eq!(negotiate(Some("application/json"), v3), None);
        assert_eq!(negotiate(Some("text/vcard;q=0"), v3), None);
    }

    #[test]
    fn filters() {
        let card = rp_vcard::parse(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ana García\r\nEMAIL;TYPE=WORK:ana@example.org\r\nEND:VCARD\r\n",
            &Limits::STORED,
        )
        .unwrap();
        let q = |xml_text: &str| {
            let root = xml::parse(xml_text).unwrap();
            QueryFilter::of(Some(&root)).unwrap()
        };
        let ns = "xmlns:R=\"urn:ietf:params:xml:ns:carddav\"";
        assert!(q(&format!(
            "<R:filter {ns}><R:prop-filter name=\"FN\"><R:text-match>garcia</R:text-match></R:prop-filter></R:filter>"
        ))
        .matches(&card));
        assert!(!q(&format!(
            "<R:filter {ns}><R:prop-filter name=\"FN\"><R:text-match collation=\"i;octet\">garcia</R:text-match></R:prop-filter></R:filter>"
        ))
        .matches(&card));
        assert!(q(&format!(
            "<R:filter {ns} test=\"allof\"><R:prop-filter name=\"EMAIL\"><R:text-match match-type=\"starts-with\">ANA@</R:text-match></R:prop-filter><R:prop-filter name=\"TEL\"><R:is-not-defined/></R:prop-filter></R:filter>"
        ))
        .matches(&card));
        assert!(q(&format!(
            "<R:filter {ns}><R:prop-filter name=\"EMAIL\"><R:param-filter name=\"TYPE\"><R:text-match match-type=\"equals\">work</R:text-match></R:param-filter></R:prop-filter></R:filter>"
        ))
        .matches(&card));
        assert!(!q(&format!(
            "<R:filter {ns}><R:prop-filter name=\"FN\"><R:text-match negate-condition=\"yes\">ana</R:text-match></R:prop-filter></R:filter>"
        ))
        .matches(&card));
        let pushed = q(&format!(
            "<R:filter {ns}><R:prop-filter name=\"FN\"><R:text-match match-type=\"starts-with\">ana g</R:text-match></R:prop-filter></R:filter>"
        ));
        assert_eq!(pushed.pushdown().as_deref(), Some("ana g"));
        let root = xml::parse(&format!(
            "<R:filter {ns}><R:prop-filter name=\"FN\"><R:text-match collation=\"i;klingon\">x</R:text-match></R:prop-filter></R:filter>"
        ))
        .unwrap();
        assert!(QueryFilter::of(Some(&root)).is_err());
    }
}
