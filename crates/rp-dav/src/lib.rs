//! CalDAV (RFC 4791) and CardDAV (RFC 6352) over HTTP: XML, methods and
//! reports (docs/calendar.md and docs/contacts.md, section 4). It calls
//! only `rp-calendar` and `rp-contacts`.
//!
//! `rp-http` authenticates the request (HTTP Basic) and hands it here with
//! the account. Unauthenticated `OPTIONS` and the `/.well-known/caldav` and
//! `/.well-known/carddav` redirects are answered by [`options`] and
//! [`well_known`].

mod carddav;
mod methods;
pub mod path;
mod props;
mod report;
pub mod xml;

#[cfg(test)]
mod carddav_tests;
#[cfg(test)]
mod tests;

use axum::body::{Body, Bytes, to_bytes};
use axum::extract::Request;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use path::{Collection, Path};
use props::{Cal, Resource};
use rp_calendar::{Account, Actor, CalendarError, Calendars, Refusal};
use rp_contacts::Contacts;

/// The DAV compliance classes with both calendars and contacts on. No
/// class 2: there is no locking.
pub const DAV_HEADER: &str =
    "1, 3, access-control, calendar-access, calendar-auto-schedule, addressbook";
const DAV_CALENDARS: &str = "1, 3, access-control, calendar-access, calendar-auto-schedule";
const DAV_CONTACTS: &str = "1, 3, access-control, addressbook";
const DAV_NONE: &str = "1, 3, access-control";
const ALLOW: &str =
    "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, MKCALENDAR, MKCOL, MOVE, REPORT, POST";

/// The `DAV` header for the features that are on: each token appears only
/// when its feature is enabled (docs/contacts.md 4.2).
pub fn dav_header(calendars: bool, contacts: bool) -> &'static str {
    match (calendars, contacts) {
        (true, true) => DAV_HEADER,
        (true, false) => DAV_CALENDARS,
        (false, true) => DAV_CONTACTS,
        (false, false) => DAV_NONE,
    }
}
/// The largest request body: an object of 1 MiB plus room for XML.
pub const MAX_BODY: usize = 1_048_576 + 65_536;
const XML_TYPE: &str = "application/xml; charset=utf-8";

#[derive(Clone)]
pub struct Dav {
    calendars: Option<Calendars>,
    contacts: Option<Contacts>,
}

impl Dav {
    /// With a feature off, its home paths are 404 and the principal omits
    /// its home-set.
    pub fn new(calendars: Option<Calendars>, contacts: Option<Contacts>) -> Self {
        Self {
            calendars,
            contacts,
        }
    }

    pub fn calendars(&self) -> Option<&Calendars> {
        self.calendars.as_ref()
    }

    pub fn contacts(&self) -> Option<&Contacts> {
        self.contacts.as_ref()
    }

    /// The `DAV` header of this server.
    pub fn header(&self) -> &'static str {
        dav_header(self.calendars.is_some(), self.contacts.is_some())
    }

    /// Unauthenticated `OPTIONS`.
    pub fn options(&self) -> Response {
        set_dav(options_response(), self.header())
    }

    /// Handles a request authenticated as `account`.
    pub async fn handle(&self, account: &Account, request: Request) -> Response {
        let (parts, body) = request.into_parts();
        let declared = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let header = self.header();
        if declared.is_some_and(|n| n > MAX_BODY as u64) {
            return set_dav(status(StatusCode::PAYLOAD_TOO_LARGE), header);
        }
        let body = match to_bytes(body, MAX_BODY).await {
            Ok(body) => body,
            Err(_) => return set_dav(status(StatusCode::PAYLOAD_TOO_LARGE), header),
        };
        let ctx = Ctx {
            calendars: self.calendars.as_ref(),
            contacts: self.contacts.as_ref(),
            dav_header: header,
            me: account,
            actor: Actor::new(account),
            headers: &parts.headers,
            path: parts.uri.path(),
        };
        let response = match ctx.dispatch(&parts.method, body).await {
            Ok(response) => response,
            Err(error) => error.into_response(),
        };
        set_dav(response, header)
    }
}

fn options_response() -> Response {
    (
        StatusCode::OK,
        [
            (header::ALLOW, HeaderValue::from_static(ALLOW)),
            (header::CONTENT_LENGTH, HeaderValue::from_static("0")),
        ],
    )
        .into_response()
}

/// Unauthenticated `OPTIONS`, with both features on.
pub fn options() -> Response {
    with_dav(options_response())
}

/// `/.well-known/caldav` and `/.well-known/carddav`: 301 to `/dav/` for
/// every method.
pub fn well_known() -> Response {
    (
        StatusCode::MOVED_PERMANENTLY,
        [(header::LOCATION, HeaderValue::from_static(path::ROOT))],
    )
        .into_response()
}

fn with_dav(response: Response) -> Response {
    set_dav(response, DAV_HEADER)
}

fn set_dav(mut response: Response, value: &'static str) -> Response {
    response
        .headers_mut()
        .insert("dav", HeaderValue::from_static(value));
    response
}

fn status(code: StatusCode) -> Response {
    code.into_response()
}

/// What went wrong, as the response it becomes.
#[derive(Debug)]
pub(crate) enum DavError {
    Status(StatusCode),
    /// A precondition element (inner XML of `D:error`) with its status.
    Condition(StatusCode, String),
    Server(String),
}

impl DavError {
    fn into_response(self) -> Response {
        match self {
            DavError::Status(code) => status(code),
            DavError::Condition(code, inner) => {
                let body = format!(
                    "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error {}>{inner}</D:error>",
                    xml::NAMESPACES
                );
                (code, [(header::CONTENT_TYPE, XML_TYPE)], body).into_response()
            }
            DavError::Server(error) => {
                tracing::warn!(%error, "dav request failed");
                status(StatusCode::INTERNAL_SERVER_ERROR)
            }
        }
    }

    pub(crate) fn forbidden(condition: &str) -> Self {
        DavError::Condition(StatusCode::FORBIDDEN, condition.to_owned())
    }

    pub(crate) fn bad_request() -> Self {
        DavError::Status(StatusCode::BAD_REQUEST)
    }

    pub(crate) fn need_privileges(resource: &str, privilege: &str) -> Self {
        DavError::Condition(
            StatusCode::FORBIDDEN,
            format!(
                "<D:need-privileges><D:resource>{}<D:privilege><D:{privilege}/></D:privilege>\
                 </D:resource></D:need-privileges>",
                xml::href(resource)
            ),
        )
    }

    /// The CalDAV precondition of an iCalendar error (section 4.6).
    fn ical(error: &rp_ical::IcalError) -> Self {
        use rp_ical::IcalError as E;
        let condition = match error {
            E::TooLarge => "<C:max-resource-size/>",
            E::TooManyLines | E::Syntax { .. } => "<C:valid-calendar-data/>",
            E::TooManyOverrides | E::InvalidObject(_) => "<C:valid-calendar-object-resource/>",
            E::TooManyAttendees => "<C:max-attendees-per-instance/>",
            E::UnsupportedComponent(_) => "<C:supported-calendar-component/>",
            E::BeforeMinDate => "<C:min-date-time/>",
            E::AfterMaxDate => "<C:max-date-time/>",
        };
        DavError::forbidden(condition)
    }

    /// The general mapping of section 4.7. `resource` is the request path,
    /// for `need-privileges`.
    pub(crate) fn from_calendar(error: CalendarError, resource: &str) -> Self {
        match error {
            CalendarError::NotFound => DavError::Status(StatusCode::NOT_FOUND),
            CalendarError::Forbidden => DavError::need_privileges(resource, "write"),
            CalendarError::PreconditionFailed => DavError::Status(StatusCode::PRECONDITION_FAILED),
            CalendarError::Invalid(error) => DavError::ical(&error),
            CalendarError::Refused(why) => match why {
                Refusal::UidConflict { .. } | Refusal::UidChanged => {
                    DavError::forbidden("<C:no-uid-conflict/>")
                }
                Refusal::UidInOtherCalendar { .. } => {
                    DavError::forbidden("<C:unique-scheduling-object-resource/>")
                }
                Refusal::TooLarge => DavError::forbidden("<C:max-resource-size/>"),
                Refusal::TooManyAttendees => DavError::forbidden("<C:max-attendees-per-instance/>"),
                Refusal::TooManyObjects | Refusal::TooManyCalendars => {
                    DavError::forbidden("<D:quota-not-exceeded/>")
                }
                Refusal::TooManyInstances => {
                    DavError::forbidden("<D:number-of-matches-within-limits/>")
                }
                Refusal::ScheduledEventInSharedCalendar => {
                    DavError::forbidden("<C:allowed-organizer-scheduling-object-change/>")
                }
                Refusal::NotOrganizerChange => {
                    DavError::forbidden("<C:allowed-attendee-scheduling-object-change/>")
                }
                Refusal::PrivateEvent => DavError::need_privileges(resource, "write-content"),
                Refusal::DateOutOfRange => DavError::forbidden("<C:max-date-time/>"),
                _ => DavError::Status(StatusCode::FORBIDDEN),
            },
            CalendarError::Store(error) => DavError::Server(error.to_string()),
            CalendarError::Mail(error) => DavError::Server(error.to_string()),
        }
    }
}

pub(crate) type DavResult<T> = Result<T, DavError>;

/// One request being answered.
pub(crate) struct Ctx<'a> {
    pub calendars: Option<&'a Calendars>,
    pub contacts: Option<&'a Contacts>,
    pub dav_header: &'static str,
    pub me: &'a Account,
    pub actor: Actor<'a>,
    pub headers: &'a HeaderMap,
    pub path: &'a str,
}

impl Ctx<'_> {
    /// The calendar domain; 404 when calendars are off.
    pub(crate) fn cals(&self) -> DavResult<&Calendars> {
        self.calendars
            .ok_or(DavError::Status(StatusCode::NOT_FOUND))
    }

    /// The contacts domain; 404 when contacts are off.
    pub(crate) fn cons(&self) -> DavResult<&Contacts> {
        self.contacts.ok_or(DavError::Status(StatusCode::NOT_FOUND))
    }

    async fn dispatch(&self, method: &Method, body: Bytes) -> DavResult<Response> {
        if method.as_str() != "OPTIONS"
            && let Some(target) = Path::parse(self.path)
        {
            if target.is_contacts() {
                return self.carddav(method, body, target).await;
            }
            // The shared resources answer for either feature; everything
            // else is the calendars'.
            if !matches!(target, Path::Root | Path::Principals | Path::Principal(_)) {
                self.cals()?;
            } else if method.as_str() == "PROPPATCH" && self.calendars.is_none() {
                return self.carddav(method, body, target).await;
            }
        }
        match method.as_str() {
            "OPTIONS" => Ok(set_dav(options_response(), self.dav_header)),
            "PROPFIND" => self.propfind(&body).await,
            "PROPPATCH" => self.proppatch(&body).await,
            "MKCALENDAR" => self.mkcalendar(&body, false).await,
            "MKCOL" => self.mkcalendar(&body, true).await,
            "GET" => self.get(false).await,
            "HEAD" => self.get(true).await,
            "PUT" => self.put(&body).await,
            "DELETE" => self.delete().await,
            "MOVE" => self.move_object().await,
            "REPORT" => self.report(&body).await,
            "POST" => self.post(&body).await,
            _ => Err(DavError::Status(StatusCode::METHOD_NOT_ALLOWED)),
        }
    }

    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
    }

    pub(crate) fn fail(&self, error: CalendarError) -> DavError {
        DavError::from_calendar(error, self.path)
    }

    /// The parsed request path; 404 outside the layout.
    pub(crate) fn target(&self) -> DavResult<Path> {
        Path::parse(self.path).ok_or(DavError::Status(StatusCode::NOT_FOUND))
    }

    /// A home or anything in it must be the caller's own.
    pub(crate) fn own(&self, account: rp_calendar::AccountId) -> DavResult<()> {
        if account == self.me.id {
            Ok(())
        } else {
            Err(DavError::Status(StatusCode::NOT_FOUND))
        }
    }

    /// A calendar collection of the caller's home; `None` when there is
    /// none at that name.
    pub(crate) async fn calendar(
        &self,
        home_of: rp_calendar::AccountId,
        collection: &Collection,
    ) -> DavResult<Option<Cal>> {
        if home_of != self.me.id {
            return Ok(None);
        }
        let view = match collection {
            Collection::Own(slug) => self
                .cals()?
                .calendar_by_slug(&self.actor, slug)
                .await
                .map_err(|e| self.fail(e))?,
            Collection::Shared { owner, id } => {
                if *owner == self.me.id {
                    None
                } else {
                    match self.cals()?.calendar(&self.actor, *owner, *id).await {
                        Ok(view) if view.is_subscribed => Some(view),
                        Ok(_) | Err(CalendarError::NotFound) => None,
                        Err(error) => return Err(self.fail(error)),
                    }
                }
            }
        };
        Ok(view.map(|view| Cal {
            href: path::collection(home_of, collection),
            view,
        }))
    }

    /// The collection for a view as it appears in the caller's home.
    pub(crate) fn cal_of(&self, view: rp_calendar::CalendarView) -> Cal {
        let collection = if view.owner == self.me.id {
            Collection::Own(view.slug.clone())
        } else {
            Collection::Shared {
                owner: view.owner,
                id: view.id,
            }
        };
        Cal {
            href: path::collection(self.me.id, &collection),
            view,
        }
    }

    /// Every collection of the caller's home: own calendars and the shared
    /// ones they keep.
    pub(crate) async fn home_calendars(&self) -> DavResult<Vec<Cal>> {
        let views = self
            .cals()?
            .calendars(&self.actor)
            .await
            .map_err(|e| self.fail(e))?;
        Ok(views
            .into_iter()
            .filter(|v| v.is_subscribed)
            .map(|v| self.cal_of(v))
            .collect())
    }

    pub(crate) async fn principal_resource(
        &self,
        account: rp_calendar::AccountId,
    ) -> DavResult<Option<Resource>> {
        let (account, addresses) = match (self.calendars, self.contacts) {
            (Some(calendars), _) => {
                let Some(account) = calendars
                    .principal(&self.actor, account)
                    .await
                    .map_err(|e| self.fail(e))?
                else {
                    return Ok(None);
                };
                let addresses = calendars
                    .addresses(account.id)
                    .await
                    .map_err(|e| self.fail(e))?;
                (account, addresses)
            }
            (None, Some(contacts)) => {
                let Some(account) = contacts
                    .account(account)
                    .await
                    .map_err(|e| self.fail_contacts(e))?
                else {
                    return Ok(None);
                };
                let addresses = contacts
                    .addresses(account.id)
                    .await
                    .map_err(|e| self.fail_contacts(e))?;
                (account, addresses)
            }
            (None, None) => return Ok(None),
        };
        let principal_address = if account.id == self.me.id {
            self.principal_address().await?
        } else {
            None
        };
        Ok(Some(Resource::Principal {
            account,
            addresses,
            calendars: self.calendars.is_some(),
            contacts: self.contacts.is_some(),
            principal_address,
        }))
    }

    pub(crate) async fn inbox_resource(&self) -> DavResult<Resource> {
        let views = self
            .cals()?
            .calendars_of(&self.actor, self.me.id)
            .await
            .map_err(|e| self.fail(e))?;
        let default = views
            .into_iter()
            .find(|v| v.is_default)
            .map(|v| self.cal_of(v).href);
        Ok(Resource::Inbox { default })
    }
}

/// A multistatus document from its `D:response` elements.
pub(crate) fn multistatus(responses: &str, extra: &str) -> Response {
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus {}>{responses}{extra}</D:multistatus>",
        xml::NAMESPACES
    );
    (
        StatusCode::MULTI_STATUS,
        [(header::CONTENT_TYPE, XML_TYPE)],
        Body::from(body),
    )
        .into_response()
}

pub(crate) fn status_line(code: StatusCode) -> String {
    format!(
        "HTTP/1.1 {} {}",
        code.as_u16(),
        code.canonical_reason().unwrap_or("")
    )
}
