//! Properties of each resource (docs/calendar.md 4.4).

use crate::path;
use crate::xml::{APPLE, CALDAV, CARDDAV, CS, DAV, element, escape, href};
use rp_calendar::{Access, Account, Availability, CalendarView, ObjectMeta};
use rp_ical::jiff::Timestamp;

/// A property name: namespace and local name.
pub type Name = (String, String);

pub fn name(ns: &str, local: &str) -> Name {
    (ns.to_owned(), local.to_owned())
}

/// A calendar collection as one user addresses it.
#[derive(Clone, Debug)]
pub struct Cal {
    pub view: CalendarView,
    /// The href of the collection in the viewer's home.
    pub href: String,
}

/// A resource with what its properties need.
#[derive(Clone, Debug)]
pub enum Resource {
    Root,
    Principals,
    Principal {
        account: Account,
        /// Lowercase, the login first.
        addresses: Vec<String>,
        /// Which home-sets the principal shows.
        calendars: bool,
        contacts: bool,
        /// The href of the user's own directory card, when visible.
        principal_address: Option<String>,
    },
    CalendarsRoot,
    Home,
    Inbox {
        /// The href of the default calendar.
        default: Option<String>,
    },
    Outbox,
    Calendar(Cal),
    Object {
        cal: Cal,
        meta: ObjectMeta,
        /// The text the viewer gets, when it was loaded.
        text: Option<String>,
        /// A scheduling object: it gets a Schedule-Tag.
        scheduling: Option<bool>,
    },
    /// A CardDAV resource (docs/contacts.md 4.4).
    Contacts(crate::carddav::Res),
}

/// The server's limits, as CalDAV reports them.
const MAX_RESOURCE_SIZE: &str = "1048576";
const MIN_DATE_TIME: &str = "19000101T000000Z";
const MAX_DATE_TIME: &str = "21000101T000000Z";
const MAX_INSTANCES: &str = "1000";
const MAX_ATTENDEES: &str = "100";

pub fn sync_token(view: &CalendarView) -> String {
    format!("urn:rustpost:sync:{}:{}", view.id, view.modseq)
}

pub fn ctag(view: &CalendarView) -> String {
    format!("\"{}\"", view.modseq)
}

/// `#RRGGBB` as Apple writes it, with full alpha.
pub fn apple_color(color: &str) -> String {
    format!("{color}FF")
}

/// HTTP-date of Unix seconds.
pub fn http_date(seconds: i64) -> String {
    Timestamp::from_second(seconds)
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .strftime("%a, %d %b %Y %H:%M:%S GMT")
        .to_string()
}

pub(crate) fn privileges(names: &[(&str, &str)]) -> String {
    names
        .iter()
        .map(|(ns, n)| format!("<D:privilege>{}</D:privilege>", element(ns, n, "")))
        .collect()
}

pub(crate) const WRITE_PRIVILEGES: [(&str, &str); 8] = [
    (DAV, "read"),
    (DAV, "write"),
    (DAV, "write-properties"),
    (DAV, "write-content"),
    (DAV, "bind"),
    (DAV, "unbind"),
    (DAV, "read-current-user-privilege-set"),
    (CALDAV, "read-free-busy"),
];

const READ_PRIVILEGES: [(&str, &str); 3] = [
    (DAV, "read"),
    (DAV, "read-current-user-privilege-set"),
    (CALDAV, "read-free-busy"),
];

pub(crate) fn reports(names: &[(&str, &str)]) -> String {
    names
        .iter()
        .map(|(ns, n)| {
            format!(
                "<D:supported-report><D:report>{}</D:report></D:supported-report>",
                element(ns, n, "")
            )
        })
        .collect()
}

pub(crate) fn ace(principal: &str, grant: &[(&str, &str)]) -> String {
    let grant: String = grant
        .iter()
        .map(|(ns, n)| format!("<D:privilege>{}</D:privilege>", element(ns, n, "")))
        .collect();
    format!(
        "<D:ace><D:principal>{}</D:principal><D:grant>{grant}</D:grant><D:protected/></D:ace>",
        href(principal)
    )
}

fn calendar_privileges(access: Access) -> String {
    if access.can_write() {
        privileges(&WRITE_PRIVILEGES)
    } else {
        privileges(&READ_PRIVILEGES)
    }
}

/// The value of a property (its inner XML), or `None` when the resource
/// does not have it. `me` is the authenticated account.
pub fn value(me: &Account, resource: &Resource, ns: &str, local: &str) -> Option<String> {
    let me_principal = path::principal(me.id);
    // Every resource.
    match (ns, local) {
        (DAV, "current-user-principal") => return Some(href(&me_principal)),
        (DAV, "principal-collection-set") => return Some(href(path::PRINCIPALS)),
        _ => {}
    }
    match resource {
        Resource::Root | Resource::Principals | Resource::CalendarsRoot => match (ns, local) {
            (DAV, "resourcetype") => Some("<D:collection/>".into()),
            (DAV, "displayname") => Some("RustPost".into()),
            (DAV, "current-user-privilege-set") => Some(privileges(&[(DAV, "read")])),
            (DAV, "supported-report-set") => Some(match resource {
                Resource::Principals => reports(&[
                    (DAV, "principal-property-search"),
                    (DAV, "principal-search-property-set"),
                    (DAV, "expand-property"),
                ]),
                _ => reports(&[(DAV, "expand-property")]),
            }),
            (DAV, "owner") => Some(String::new()),
            (DAV, "acl") => Some(String::new()),
            _ => None,
        },
        Resource::Principal {
            account,
            addresses,
            calendars,
            contacts,
            principal_address,
        } => {
            let own = account.id == me.id;
            let calendar_prop = ns == CALDAV || (ns == CS && local == "email-address-set");
            if calendar_prop && !calendars && local != "calendar-user-address-set" {
                return None;
            }
            match (ns, local) {
                (CARDDAV, "addressbook-home-set") if *contacts && own => {
                    return Some(href(&path::book_home(account.id)));
                }
                (CARDDAV, "directory-gateway") if *contacts && own => {
                    return Some(href(path::GATEWAY));
                }
                (CARDDAV, "principal-address") if *contacts && own => {
                    return principal_address.as_deref().map(href);
                }
                (CARDDAV, _) => return None,
                _ => {}
            }
            // Other users' principals show only who they are.
            if !own
                && !matches!(
                    (ns, local),
                    (DAV, "displayname")
                        | (CALDAV, "calendar-user-address-set")
                        | (DAV, "resourcetype")
                        | (DAV, "principal-URL")
                )
            {
                return None;
            }
            match (ns, local) {
                (DAV, "resourcetype") => Some("<D:principal/>".into()),
                (DAV, "displayname") => Some(escape(&account.display_name)),
                (DAV, "principal-URL") => Some(href(&path::principal(account.id))),
                (DAV, "owner") => Some(href(&path::principal(account.id))),
                (CALDAV, "calendar-home-set") => Some(href(&path::home(account.id))),
                (CALDAV, "calendar-user-address-set") => Some(
                    addresses
                        .iter()
                        .enumerate()
                        .map(|(i, a)| {
                            let attr = if i == 0 { " preferred=\"1\"" } else { "" };
                            format!("<D:href{attr}>mailto:{}</D:href>", escape(a))
                        })
                        .collect(),
                ),
                (CALDAV, "calendar-user-type") => Some("INDIVIDUAL".into()),
                (CALDAV, "schedule-inbox-URL") => Some(href(&path::inbox(account.id))),
                (CALDAV, "schedule-outbox-URL") => Some(href(&path::outbox(account.id))),
                (CS, "email-address-set") => Some(
                    addresses
                        .iter()
                        .map(|a| format!("<CS:email-address>{}</CS:email-address>", escape(a)))
                        .collect(),
                ),
                (DAV, "group-membership") => Some(String::new()),
                (DAV, "current-user-privilege-set") => Some(privileges(&[
                    (DAV, "read"),
                    (DAV, "read-current-user-privilege-set"),
                ])),
                (DAV, "supported-report-set") => Some(reports(&[
                    (DAV, "expand-property"),
                    (DAV, "principal-property-search"),
                    (DAV, "principal-search-property-set"),
                ])),
                (DAV, "acl") => Some(ace(&path::principal(account.id), &[(DAV, "all")])),
                _ => None,
            }
        }
        Resource::Home => match (ns, local) {
            (DAV, "resourcetype") => Some("<D:collection/>".into()),
            (DAV, "displayname") => Some(escape(&me.display_name)),
            (DAV, "owner") => Some(href(&me_principal)),
            (DAV, "current-user-privilege-set") => Some(privileges(&WRITE_PRIVILEGES[..7])),
            (DAV, "supported-report-set") => Some(reports(&[
                (CALDAV, "calendar-multiget"),
                (DAV, "expand-property"),
            ])),
            (DAV, "acl") => Some(ace(&me_principal, &[(DAV, "all")])),
            _ => None,
        },
        Resource::Inbox { default } => match (ns, local) {
            (DAV, "resourcetype") => Some("<D:collection/><C:schedule-inbox/>".into()),
            (DAV, "displayname") => Some("Inbox".into()),
            (DAV, "owner") => Some(href(&me_principal)),
            (DAV, "current-user-privilege-set") => Some(privileges(&[
                (DAV, "read"),
                (DAV, "read-current-user-privilege-set"),
                (CALDAV, "schedule-deliver"),
            ])),
            (DAV, "supported-report-set") => Some(reports(&[(DAV, "expand-property")])),
            (DAV, "acl") => Some(ace(&me_principal, &[(DAV, "all")])),
            (CALDAV, "schedule-default-calendar-URL") => default.as_deref().map(href),
            (DAV, "sync-token") => Some("urn:rustpost:sync:inbox:1".into()),
            (CS, "getctag") => Some("\"1\"".into()),
            _ => None,
        },
        Resource::Outbox => match (ns, local) {
            (DAV, "resourcetype") => Some("<D:collection/><C:schedule-outbox/>".into()),
            (DAV, "displayname") => Some("Outbox".into()),
            (DAV, "owner") => Some(href(&me_principal)),
            (DAV, "current-user-privilege-set") => Some(privileges(&[
                (DAV, "read"),
                (DAV, "read-current-user-privilege-set"),
                (CALDAV, "schedule-send"),
            ])),
            (DAV, "supported-report-set") => Some(reports(&[(DAV, "expand-property")])),
            (DAV, "acl") => Some(ace(&me_principal, &[(DAV, "all")])),
            _ => None,
        },
        Resource::Calendar(cal) => calendar_value(cal, ns, local),
        Resource::Contacts(res) => crate::carddav::value(me, res, ns, local),
        Resource::Object {
            cal,
            meta,
            text,
            scheduling,
        } => match (ns, local) {
            (DAV, "resourcetype") => Some(String::new()),
            (DAV, "getetag") => Some(escape(&meta.etag())),
            (DAV, "getcontenttype") => {
                Some("text/calendar; charset=utf-8; component=VEVENT".into())
            }
            (DAV, "getcontentlength") => Some(
                text.as_ref()
                    .map_or(meta.size, |t| t.len() as u64)
                    .to_string(),
            ),
            (DAV, "getlastmodified") => Some(http_date(meta.updated_at)),
            (DAV, "creationdate") => Some(
                Timestamp::from_second(meta.created_at)
                    .unwrap_or(Timestamp::UNIX_EPOCH)
                    .strftime("%Y-%m-%dT%H:%M:%SZ")
                    .to_string(),
            ),
            (DAV, "owner") => Some(href(&path::principal(cal.view.owner))),
            (DAV, "current-user-privilege-set") => Some(calendar_privileges(cal.view.access)),
            (DAV, "supported-report-set") => Some(String::new()),
            (DAV, "acl") => Some(calendar_acl(cal)),
            (CALDAV, "schedule-tag") if *scheduling == Some(true) => {
                Some(escape(&meta.schedule_tag()))
            }
            (CALDAV, "calendar-data") => text.as_deref().map(escape),
            _ => None,
        },
    }
}

fn calendar_acl(cal: &Cal) -> String {
    let view = &cal.view;
    let mut out = ace(&path::principal(view.owner), &[(DAV, "all")]);
    for share in &view.shares {
        let grant: &[(&str, &str)] = match share.access {
            rp_calendar::ShareAccess::Write => {
                &[(DAV, "read"), (CALDAV, "read-free-busy"), (DAV, "write")]
            }
            rp_calendar::ShareAccess::Read => &[(DAV, "read"), (CALDAV, "read-free-busy")],
        };
        out.push_str(&ace(&path::principal(share.grantee), grant));
    }
    out
}

fn calendar_value(cal: &Cal, ns: &str, local: &str) -> Option<String> {
    let view = &cal.view;
    match (ns, local) {
        (DAV, "resourcetype") => {
            let mut types = "<D:collection/><C:calendar/>".to_owned();
            if view.access != Access::Owner {
                types.push_str("<CS:shared/>");
            } else if !view.shares.is_empty() {
                types.push_str("<CS:shared-owner/>");
            }
            Some(types)
        }
        (DAV, "displayname") => Some(escape(&view.name)),
        (DAV, "owner") => Some(href(&path::principal(view.owner))),
        (DAV, "current-user-privilege-set") => Some(calendar_privileges(view.access)),
        (DAV, "supported-report-set") => Some(reports(&[
            (CALDAV, "calendar-query"),
            (CALDAV, "calendar-multiget"),
            (CALDAV, "free-busy-query"),
            (DAV, "sync-collection"),
            (DAV, "expand-property"),
        ])),
        (DAV, "acl") => Some(calendar_acl(cal)),
        (DAV, "sync-token") => Some(escape(&sync_token(view))),
        (CS, "getctag") => Some(escape(&ctag(view))),
        (CALDAV, "calendar-description") => view.description.as_deref().map(escape),
        (APPLE, "calendar-color") => view.color.as_deref().map(apple_color),
        (APPLE, "calendar-order") => Some(view.sort_order.to_string()),
        (CALDAV, "supported-calendar-component-set") => Some("<C:comp name=\"VEVENT\"/>".into()),
        (CALDAV, "supported-calendar-data") => {
            Some("<C:calendar-data content-type=\"text/calendar\" version=\"2.0\"/>".into())
        }
        (CALDAV, "calendar-timezone") => {
            let zone = view.time_zone.as_deref()?;
            let year = Timestamp::now()
                .strftime("%Y")
                .to_string()
                .parse()
                .unwrap_or(2026);
            let vtimezone = rp_ical::tz::vtimezone(zone, year)?;
            let mut calendar = rp_ical::IcalObject::new();
            calendar.root.children.push(vtimezone);
            Some(escape(&calendar.to_text()))
        }
        (CALDAV, "schedule-calendar-transp") => Some(match view.availability {
            Availability::All if view.access == Access::Owner => "<C:opaque/>".into(),
            _ => "<C:transparent/>".into(),
        }),
        (CALDAV, "max-resource-size") => Some(MAX_RESOURCE_SIZE.into()),
        (CALDAV, "min-date-time") => Some(MIN_DATE_TIME.into()),
        (CALDAV, "max-date-time") => Some(MAX_DATE_TIME.into()),
        (CALDAV, "max-instances") => Some(MAX_INSTANCES.into()),
        (CALDAV, "max-attendees-per-instance") => Some(MAX_ATTENDEES.into()),
        _ => None,
    }
}

/// The properties `allprop` returns: the WebDAV live ones (RFC 4791 keeps
/// CalDAV properties out of it).
pub fn allprop(resource: &Resource) -> Vec<Name> {
    if let Resource::Contacts(res) = resource {
        return crate::carddav::allprop(res);
    }
    let mut names = vec![name(DAV, "resourcetype"), name(DAV, "displayname")];
    if matches!(resource, Resource::Object { .. }) {
        names = vec![
            name(DAV, "resourcetype"),
            name(DAV, "getetag"),
            name(DAV, "getcontenttype"),
            name(DAV, "getcontentlength"),
            name(DAV, "getlastmodified"),
            name(DAV, "creationdate"),
        ];
    }
    names
}

/// Every property a resource has, for `propname`.
pub fn propnames(me: &Account, resource: &Resource) -> Vec<Name> {
    if let Resource::Contacts(res) = resource {
        return crate::carddav::propnames(me, res);
    }
    const CANDIDATES: [(&str, &str); 37] = [
        (DAV, "resourcetype"),
        (DAV, "displayname"),
        (DAV, "current-user-principal"),
        (DAV, "principal-collection-set"),
        (DAV, "owner"),
        (DAV, "current-user-privilege-set"),
        (DAV, "supported-report-set"),
        (DAV, "acl"),
        (DAV, "principal-URL"),
        (DAV, "group-membership"),
        (DAV, "sync-token"),
        (DAV, "getetag"),
        (DAV, "getcontenttype"),
        (DAV, "getcontentlength"),
        (DAV, "getlastmodified"),
        (DAV, "creationdate"),
        (CALDAV, "calendar-home-set"),
        (CALDAV, "calendar-user-address-set"),
        (CALDAV, "calendar-user-type"),
        (CALDAV, "schedule-inbox-URL"),
        (CALDAV, "schedule-outbox-URL"),
        (CALDAV, "schedule-default-calendar-URL"),
        (CALDAV, "calendar-description"),
        (CALDAV, "supported-calendar-component-set"),
        (CALDAV, "supported-calendar-data"),
        (CALDAV, "calendar-timezone"),
        (CALDAV, "schedule-calendar-transp"),
        (CALDAV, "max-resource-size"),
        (CALDAV, "min-date-time"),
        (CALDAV, "max-date-time"),
        (CALDAV, "max-instances"),
        (CALDAV, "max-attendees-per-instance"),
        (CALDAV, "schedule-tag"),
        (CS, "getctag"),
        (CS, "email-address-set"),
        (APPLE, "calendar-color"),
        (APPLE, "calendar-order"),
    ];
    CANDIDATES
        .iter()
        .filter(|(ns, n)| value(me, resource, ns, n).is_some())
        .map(|(ns, n)| name(ns, n))
        .collect()
}
