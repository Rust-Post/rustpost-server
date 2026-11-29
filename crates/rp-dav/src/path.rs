//! The URL layout (docs/calendar.md 4.1, docs/contacts.md 4.1) and hrefs.

use percent_encoding::{AsciiSet, CONTROLS, percent_decode_str, utf8_percent_encode};
use rp_core::{AccountId, CalendarId};

pub const ROOT: &str = "/dav/";
pub const PRINCIPALS: &str = "/dav/principals/";
pub const CALENDARS: &str = "/dav/calendars/";
pub const ADDRESSBOOKS: &str = "/dav/addressbooks/";
/// The search-only directory gateway (docs/contacts.md 4.8).
pub const GATEWAY: &str = "/dav/directory/";
/// The directory's collection in an address book home.
pub const DIRECTORY_SEGMENT: &str = "directory";

/// What a request path names, before any lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Path {
    Root,
    Principals,
    Principal(AccountId),
    CalendarsRoot,
    Home(AccountId),
    Inbox(AccountId),
    Outbox(AccountId),
    /// A collection in a home: an own calendar's slug or a shared alias.
    Collection(AccountId, Collection),
    Object(AccountId, Collection, String),
    AddressbooksRoot,
    BookHome(AccountId),
    /// A collection in an address book home: an own book's slug, a shared
    /// alias, or `directory`.
    Book(AccountId, BookCollection),
    Card(AccountId, BookCollection, String),
    Gateway,
    GatewayCard(String),
}

impl Path {
    /// A CardDAV path.
    pub fn is_contacts(&self) -> bool {
        matches!(
            self,
            Path::AddressbooksRoot
                | Path::BookHome(_)
                | Path::Book(..)
                | Path::Card(..)
                | Path::Gateway
                | Path::GatewayCard(_)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BookCollection {
    Own(String),
    Shared { owner: AccountId, id: i64 },
    Directory,
}

impl BookCollection {
    pub fn segment(&self) -> String {
        match self {
            BookCollection::Own(slug) => slug.clone(),
            BookCollection::Shared { owner, id } => format!("shared.{owner}.{id}"),
            BookCollection::Directory => DIRECTORY_SEGMENT.to_owned(),
        }
    }

    fn parse(segment: &str) -> BookCollection {
        if segment == DIRECTORY_SEGMENT {
            return BookCollection::Directory;
        }
        match Collection::parse(segment) {
            Collection::Own(slug) => BookCollection::Own(slug),
            Collection::Shared { owner, id } => BookCollection::Shared { owner, id },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Collection {
    Own(String),
    Shared { owner: AccountId, id: CalendarId },
}

impl Collection {
    pub fn segment(&self) -> String {
        match self {
            Collection::Own(slug) => slug.clone(),
            Collection::Shared { owner, id } => format!("shared.{owner}.{id}"),
        }
    }

    fn parse(segment: &str) -> Collection {
        if let Some(rest) = segment.strip_prefix("shared.")
            && let Some((owner, id)) = rest.rsplit_once('.')
            && let (Ok(owner), Ok(id)) = (owner.parse(), id.parse())
        {
            return Collection::Shared { owner, id };
        }
        Collection::Own(segment.to_owned())
    }
}

/// The request path relative to the host, from a full URL or a path.
pub fn path_of(href: &str) -> &str {
    let href = href.trim();
    match href.find("://") {
        Some(scheme) => {
            let after = &href[scheme + 3..];
            after.find('/').map_or("/", |slash| &after[slash..])
        }
        None => href,
    }
}

impl Path {
    /// `None` for paths outside `/dav/` or that cannot be decoded.
    pub fn parse(path: &str) -> Option<Path> {
        let path = path.split(['?', '#']).next().unwrap_or("");
        let rest = path.strip_prefix("/dav")?;
        if !(rest.is_empty() || rest.starts_with('/')) {
            return None;
        }
        let mut segments = Vec::new();
        for raw in rest.split('/').filter(|s| !s.is_empty()) {
            let decoded = percent_decode_str(raw).decode_utf8().ok()?;
            if decoded.contains('/') || decoded == "." || decoded == ".." {
                return None;
            }
            segments.push(decoded.into_owned());
        }
        let account = |s: &str| s.parse::<AccountId>().ok();
        let parts: Vec<&str> = segments.iter().map(String::as_str).collect();
        Some(match parts.as_slice() {
            [] => Path::Root,
            ["principals"] => Path::Principals,
            ["principals", acct] => Path::Principal(account(acct)?),
            ["calendars"] => Path::CalendarsRoot,
            ["calendars", acct] => Path::Home(account(acct)?),
            ["calendars", acct, "inbox"] => Path::Inbox(account(acct)?),
            ["calendars", acct, "outbox"] => Path::Outbox(account(acct)?),
            ["calendars", acct, collection] => {
                Path::Collection(account(acct)?, Collection::parse(collection))
            }
            ["calendars", acct, collection, name] => Path::Object(
                account(acct)?,
                Collection::parse(collection),
                (*name).to_owned(),
            ),
            ["addressbooks"] => Path::AddressbooksRoot,
            ["addressbooks", acct] => Path::BookHome(account(acct)?),
            ["addressbooks", acct, collection] => {
                Path::Book(account(acct)?, BookCollection::parse(collection))
            }
            ["addressbooks", acct, collection, name] => Path::Card(
                account(acct)?,
                BookCollection::parse(collection),
                (*name).to_owned(),
            ),
            ["directory"] => Path::Gateway,
            ["directory", name] => Path::GatewayCard((*name).to_owned()),
            _ => return None,
        })
    }
}

/// Characters kept as they are in a path segment we write: unreserved and
/// the sub-delimiters clients use in resource names.
const SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

pub fn encode(segment: &str) -> String {
    utf8_percent_encode(segment, SEGMENT).to_string()
}

pub fn principal(account: AccountId) -> String {
    format!("{PRINCIPALS}{account}/")
}

pub fn home(account: AccountId) -> String {
    format!("{CALENDARS}{account}/")
}

pub fn inbox(account: AccountId) -> String {
    format!("{CALENDARS}{account}/inbox/")
}

pub fn outbox(account: AccountId) -> String {
    format!("{CALENDARS}{account}/outbox/")
}

pub fn collection(home_of: AccountId, collection: &Collection) -> String {
    format!("{CALENDARS}{home_of}/{}/", encode(&collection.segment()))
}

pub fn object(home_of: AccountId, collection: &Collection, name: &str) -> String {
    format!("{}{}", self::collection(home_of, collection), encode(name))
}

pub fn book_home(account: AccountId) -> String {
    format!("{ADDRESSBOOKS}{account}/")
}

pub fn book(home_of: AccountId, collection: &BookCollection) -> String {
    format!("{ADDRESSBOOKS}{home_of}/{}/", encode(&collection.segment()))
}

pub fn card(home_of: AccountId, collection: &BookCollection, name: &str) -> String {
    format!("{}{}", book(home_of, collection), encode(name))
}

pub fn gateway_card(name: &str) -> String {
    format!("{GATEWAY}{}", encode(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_layout() {
        let a = AccountId::generate();
        let b = AccountId::generate();
        assert_eq!(Path::parse("/dav"), Some(Path::Root));
        assert_eq!(Path::parse("/dav/"), Some(Path::Root));
        assert_eq!(Path::parse("/davx"), None);
        assert_eq!(Path::parse("/dav/principals/"), Some(Path::Principals));
        assert_eq!(Path::parse(&principal(a)), Some(Path::Principal(a)));
        assert_eq!(Path::parse(&home(a)), Some(Path::Home(a)));
        assert_eq!(
            Path::parse(&format!("/dav/calendars/{a}")),
            Some(Path::Home(a))
        );
        assert_eq!(Path::parse(&inbox(a)), Some(Path::Inbox(a)));
        assert_eq!(Path::parse(&outbox(a)), Some(Path::Outbox(a)));
        let own = Collection::Own("work".into());
        assert_eq!(
            Path::parse(&collection(a, &own)),
            Some(Path::Collection(a, own.clone()))
        );
        let shared = Collection::Shared { owner: b, id: 42 };
        assert_eq!(
            Path::parse(&collection(a, &shared)),
            Some(Path::Collection(a, shared.clone()))
        );
        let href = object(a, &own, "a b@x.ics");
        assert!(href.ends_with("/work/a%20b@x.ics"), "{href}");
        assert_eq!(
            Path::parse(&href),
            Some(Path::Object(a, own, "a b@x.ics".into()))
        );
        assert_eq!(Path::parse("/dav/calendars/not-an-id/"), None);
        assert_eq!(Path::parse("/dav/calendars/x/y/z/w"), None);
        assert_eq!(Path::parse(&format!("/dav/calendars/{a}/%2e%2e/")), None);
        assert_eq!(path_of("https://mail.example.org:8443/dav/x"), "/dav/x");
        assert_eq!(path_of("/dav/x"), "/dav/x");
        // CardDAV.
        assert_eq!(
            Path::parse("/dav/addressbooks/"),
            Some(Path::AddressbooksRoot)
        );
        assert_eq!(Path::parse(&book_home(a)), Some(Path::BookHome(a)));
        let dir = BookCollection::Directory;
        assert_eq!(
            Path::parse(&book(a, &dir)),
            Some(Path::Book(a, dir.clone()))
        );
        let shared = BookCollection::Shared { owner: b, id: 7 };
        let href = card(a, &shared, "x y.vcf");
        assert_eq!(
            Path::parse(&href),
            Some(Path::Card(a, shared, "x y.vcf".into()))
        );
        assert_eq!(Path::parse(GATEWAY), Some(Path::Gateway));
        assert_eq!(
            Path::parse(&gateway_card(&format!("{a}.vcf"))),
            Some(Path::GatewayCard(format!("{a}.vcf")))
        );
        assert!(Path::parse(GATEWAY).unwrap().is_contacts());
        assert!(!Path::Root.is_contacts());
    }
}
