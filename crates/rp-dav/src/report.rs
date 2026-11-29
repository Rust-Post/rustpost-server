//! REPORT (docs/calendar.md 4.5) and the outbox POST (4.8).

use crate::methods::{Want, normalize, object_resource, prop_response, status_response};
use crate::path::{self, Path};
use crate::props::{Cal, Resource, name};
use crate::xml::{self, CALDAV, DAV, Element};
use crate::{Ctx, DavError, DavResult, multistatus};
use axum::body::Bytes;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use rp_calendar::{Account, Busy, CalendarError, IcalObject, Period, Refusal, StoredObject};
use rp_ical::recur::{MAX_INSTANCES, expand};
use rp_ical::value::{self, DateOrDateTime};
use rp_ical::{Component, Limits, Line, MAX_DATE, MIN_DATE, TimeZone, tz};

/// hrefs one multiget may name.
const MAX_MULTIGET: usize = 1_000;
/// Objects per sync page when the client sets no limit: all of them.
const MAX_SYNC_PAGE: usize = 50_000;
/// Principal search results, at most.
const MAX_PRINCIPALS: u32 = 20;

/// A CalDAV date-time attribute (`20261201T000000Z`).
fn utc_attr(value: Option<&str>) -> DavResult<Option<i64>> {
    let Some(value) = value else {
        return Ok(None);
    };
    match DateOrDateTime::parse(value, false, None) {
        Some(DateOrDateTime::DateTime {
            local, utc: true, ..
        }) => Ok(Some(tz::to_instant(local, &TimeZone::UTC))),
        _ => Err(DavError::bad_request()),
    }
}

/// `start` and `end` of a `C:time-range`, defaulting to all time.
fn time_range(element: &Element) -> DavResult<(i64, i64)> {
    let start = utc_attr(element.attr("start"))?.unwrap_or(MIN_DATE);
    let end = utc_attr(element.attr("end"))?.unwrap_or(MAX_DATE);
    if end <= start {
        return Err(DavError::bad_request());
    }
    Ok((start, end))
}

fn format_utc(seconds: i64) -> String {
    format!(
        "{}Z",
        value::format_date_time(tz::to_local(seconds, &TimeZone::UTC))
    )
}

/// The text one object is reported with: whole, or expanded into UTC
/// instances for `C:expand` (RFC 4791 §9.6.5).
fn calendar_data(
    object: &StoredObject,
    expand_range: Option<(i64, i64)>,
    zone: &TimeZone,
) -> String {
    let Some((from, to)) = expand_range else {
        return object.ical.to_text();
    };
    let events = object.ical.events();
    let mut out = IcalObject::new();
    let recurring = events.len() > 1
        || events
            .first()
            .is_some_and(|e| e.prop("RRULE").is_some() || e.prop("RDATE").is_some());
    for instance in expand(&object.ical, from, to, zone, MAX_INSTANCES).instances {
        let Some(source) = events.get(instance.component) else {
            continue;
        };
        let mut event: Component = (*source).clone();
        for name in [
            "RRULE",
            "RDATE",
            "EXDATE",
            "EXRULE",
            "DTSTART",
            "DTEND",
            "DURATION",
            "RECURRENCE-ID",
        ] {
            event.remove(name);
        }
        if instance.all_day {
            let start = instance.local_start.date();
            let days = ((instance.end - instance.start) / 86_400).max(1);
            let end = start
                .checked_add(rp_ical::jiff::Span::new().days(days))
                .unwrap_or(start);
            event.push(Line::new("DTSTART", value::format_date(start)).with_param("VALUE", "DATE"));
            event.push(Line::new("DTEND", value::format_date(end)).with_param("VALUE", "DATE"));
        } else {
            event.push(Line::new("DTSTART", format_utc(instance.start)));
            event.push(Line::new("DTEND", format_utc(instance.end)));
        }
        if recurring && let Some(id) = instance.recurrence_id {
            let master_zone = events
                .first()
                .and_then(|m| m.prop("DTSTART"))
                .and_then(DateOrDateTime::from_line)
                .map(|d| tz::zone_of(&d, &object.ical, zone))
                .unwrap_or(TimeZone::UTC);
            if instance.all_day {
                event.push(
                    Line::new("RECURRENCE-ID", value::format_date(id.date()))
                        .with_param("VALUE", "DATE"),
                );
            } else {
                event.push(Line::new(
                    "RECURRENCE-ID",
                    format_utc(tz::to_instant(id, &master_zone)),
                ));
            }
        }
        out.root.children.push(event);
    }
    out.to_text()
}

/// What `C:calendar-data` in a report's `D:prop` asks for.
fn expand_of(prop: Option<&Element>) -> DavResult<Option<(i64, i64)>> {
    let Some(data) = prop.and_then(|p| p.child(CALDAV, "calendar-data")) else {
        return Ok(None);
    };
    match data.child(CALDAV, "expand") {
        Some(expand) => {
            let (start, end) = time_range(expand)?;
            Ok(Some((start, end)))
        }
        None => Ok(None),
    }
}

/// Matches a `C:text-match` against a value.
fn text_matches(element: &Element, value: &str) -> bool {
    let needle = element.text();
    let collation = element.attr("collation").unwrap_or("i;ascii-casemap");
    let found = if collation == "i;octet" {
        value.contains(needle)
    } else if collation == "i;unicode-casemap" {
        value.to_lowercase().contains(&needle.to_lowercase())
    } else {
        value
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase())
    };
    let negate = element.attr("negate-condition") == Some("yes");
    found != negate
}

/// A `C:prop-filter` against one component.
fn prop_filter(
    filter: &Element,
    component: &Component,
    object: &IcalObject,
    zone: &TimeZone,
) -> bool {
    let Some(prop_name) = filter.attr("name") else {
        return false;
    };
    let lines: Vec<&Line> = component.props(prop_name).collect();
    if filter.child(CALDAV, "is-not-defined").is_some() {
        return lines.is_empty();
    }
    if lines.is_empty() {
        return false;
    }
    lines.iter().any(|line| {
        if let Some(range) = filter.child(CALDAV, "time-range") {
            let Ok((start, end)) = time_range(range) else {
                return false;
            };
            let Some(at) = DateOrDateTime::from_line(line) else {
                return false;
            };
            let instant = tz::instant(&at, object, zone);
            if !(instant >= start && instant < end) {
                return false;
            }
        }
        if let Some(text) = filter.child(CALDAV, "text-match")
            && !text_matches(text, &line.text())
        {
            return false;
        }
        filter.children_named(CALDAV, "param-filter").all(|param| {
            let Some(param_name) = param.attr("name") else {
                return false;
            };
            let values = line.param_values(param_name);
            if param.child(CALDAV, "is-not-defined").is_some() {
                return values.is_empty();
            }
            match param.child(CALDAV, "text-match") {
                Some(text) => values.iter().any(|v| text_matches(text, v)),
                None => !values.is_empty(),
            }
        })
    })
}

/// A component's own filter (prop-filters and nested comp-filters).
fn component_matches(
    filter: &Element,
    component: &Component,
    object: &IcalObject,
    zone: &TimeZone,
) -> bool {
    filter
        .children_named(CALDAV, "prop-filter")
        .all(|p| prop_filter(p, component, object, zone))
        && filter.children_named(CALDAV, "comp-filter").all(|nested| {
            let Some(name) = nested.attr("name") else {
                return false;
            };
            let children: Vec<&Component> = component.children_named(name).collect();
            if nested.child(CALDAV, "is-not-defined").is_some() {
                return children.is_empty();
            }
            // A time range on an alarm is not evaluated: any alarm counts.
            children
                .iter()
                .any(|c| component_matches(nested, c, object, zone))
        })
}

/// What a calendar-query's filter wants: the VEVENT comp-filter (None:
/// any object), and whether it can match at all.
struct Query<'a> {
    event: Option<&'a Element>,
    range: Option<(i64, i64)>,
    nothing: bool,
}

fn query_of(filter: &Element) -> DavResult<Query<'_>> {
    let calendar = filter
        .child(CALDAV, "comp-filter")
        .ok_or_else(DavError::bad_request)?;
    if !calendar
        .attr("name")
        .is_some_and(|n| n.eq_ignore_ascii_case("VCALENDAR"))
    {
        return Ok(Query {
            event: None,
            range: None,
            nothing: true,
        });
    }
    if calendar.child(CALDAV, "is-not-defined").is_some() {
        return Ok(Query {
            event: None,
            range: None,
            nothing: true,
        });
    }
    let inner: Vec<&Element> = calendar.children_named(CALDAV, "comp-filter").collect();
    let mut query = Query {
        event: None,
        range: None,
        nothing: false,
    };
    for comp in inner {
        let name = comp.attr("name").unwrap_or("");
        if !name.eq_ignore_ascii_case("VEVENT") {
            // VTODO, VJOURNAL, VFREEBUSY: nothing of ours is one.
            if comp.child(CALDAV, "is-not-defined").is_none() {
                query.nothing = true;
            }
            continue;
        }
        if comp.child(CALDAV, "is-not-defined").is_some() {
            query.nothing = true;
            continue;
        }
        if let Some(range) = comp.child(CALDAV, "time-range") {
            query.range = Some(time_range(range)?);
        }
        query.event = Some(comp);
    }
    Ok(query)
}

impl Ctx<'_> {
    pub(crate) async fn report(&self, body: &Bytes) -> DavResult<Response> {
        let text = std::str::from_utf8(body).map_err(|_| DavError::bad_request())?;
        let root = xml::parse(text).map_err(|_| DavError::bad_request())?;
        match (root.ns.as_str(), root.name.as_str()) {
            (CALDAV, "calendar-query") => self.calendar_query(&root).await,
            (CALDAV, "calendar-multiget") => self.multiget(&root).await,
            (DAV, "sync-collection") => self.sync_collection(&root).await,
            (CALDAV, "free-busy-query") => self.free_busy_query(&root).await,
            (DAV, "expand-property") => self.expand_property(&root).await,
            (DAV, "principal-property-search") => self.principal_search(&root).await,
            (DAV, "principal-search-property-set") => Ok(self.search_property_set()),
            _ => Err(DavError::forbidden("<D:supported-report/>")),
        }
    }

    /// The calendar a report is sent to.
    async fn report_calendar(&self) -> DavResult<Cal> {
        match self.target()? {
            Path::Collection(account, collection) => self
                .calendar(account, &collection)
                .await?
                .ok_or(DavError::Status(StatusCode::NOT_FOUND)),
            Path::Home(account) => {
                self.own(account)?;
                Err(DavError::forbidden("<D:supported-report/>"))
            }
            _ => Err(DavError::forbidden("<D:supported-report/>")),
        }
    }

    fn object_response(
        &self,
        cal: &Cal,
        object: StoredObject,
        want: &Want,
        expand: Option<(i64, i64)>,
    ) -> String {
        let href = format!("{}{}", cal.href, path::encode(&object.meta.resource_name));
        let zone = self
            .calendars
            .map(|c| c.floating_zone(&cal.view))
            .unwrap_or(rp_ical::TimeZone::UTC);
        let text = calendar_data(&object, expand, &zone);
        let mut resource = object_resource(cal, object);
        if let Resource::Object { text: t, .. } = &mut resource {
            *t = Some(text);
        }
        prop_response(self, &href, &resource, want)
    }

    async fn calendar_query(&self, root: &Element) -> DavResult<Response> {
        let cal = self.report_calendar().await?;
        let prop = root.child(DAV, "prop");
        let want = prop.map(Want::of).unwrap_or(Want::AllProp(Vec::new()));
        let expand = expand_of(prop)?;
        let filter = root
            .child(CALDAV, "filter")
            .ok_or_else(DavError::bad_request)?;
        let query = query_of(filter)?;
        if query.nothing {
            return Ok(multistatus("", ""));
        }
        let (owner, id) = (cal.view.owner, cal.view.id);
        let objects: Vec<StoredObject> = match query.range {
            Some((from, to)) => self
                .cals()?
                .in_range(&self.actor, owner, id, from, to)
                .await
                .map_err(|e| self.fail(e))?,
            None => {
                let names: Vec<String> = self
                    .cals()?
                    .list(&self.actor, owner, id)
                    .await
                    .map_err(|e| self.fail(e))?
                    .into_iter()
                    .map(|m| m.resource_name)
                    .collect();
                let mut all = Vec::new();
                for chunk in names.chunks(500) {
                    all.extend(
                        self.cals()?
                            .objects_by_names(&self.actor, owner, id, chunk)
                            .await
                            .map_err(|e| self.fail(e))?,
                    );
                }
                all
            }
        };
        let zone = self.cals()?.floating_zone(&cal.view);
        let mut responses = Vec::new();
        for object in objects {
            let matches = match query.event {
                None => true,
                Some(filter) => object
                    .ical
                    .events()
                    .iter()
                    .any(|e| component_matches(filter, e, &object.ical, &zone)),
            };
            if matches {
                let name = object.meta.resource_name.clone();
                responses.push((name, self.object_response(&cal, object, &want, expand)));
            }
        }
        responses.sort();
        let body: String = responses.into_iter().map(|(_, r)| r).collect();
        Ok(multistatus(&body, ""))
    }

    async fn multiget(&self, root: &Element) -> DavResult<Response> {
        let hrefs: Vec<&str> = root
            .children_named(DAV, "href")
            .map(Element::text)
            .collect();
        if hrefs.len() > MAX_MULTIGET {
            return Err(DavError::forbidden("<D:number-of-matches-within-limits/>"));
        }
        match self.target()? {
            Path::Collection(..) => {
                self.report_calendar().await?;
            }
            Path::Home(account) => self.own(account)?,
            _ => return Err(DavError::forbidden("<D:supported-report/>")),
        }
        let prop = root.child(DAV, "prop");
        let want = prop.map(Want::of).unwrap_or(Want::AllProp(Vec::new()));
        let expand = expand_of(prop)?;
        let mut out = String::new();
        for href in hrefs {
            let found = match Path::parse(path::path_of(href)) {
                Some(Path::Object(account, collection, name)) => {
                    match self.calendar(account, &collection).await? {
                        Some(cal) => match self
                            .cals()?
                            .object_by_name(&self.actor, cal.view.owner, cal.view.id, &name)
                            .await
                        {
                            Ok(object) => Some((cal, object)),
                            Err(CalendarError::NotFound) => None,
                            Err(error) => return Err(self.fail(error)),
                        },
                        None => None,
                    }
                }
                _ => None,
            };
            match found {
                Some((cal, object)) => {
                    out.push_str(&self.object_response(&cal, object, &want, expand))
                }
                None => out.push_str(&status_response(href, StatusCode::NOT_FOUND)),
            }
        }
        Ok(multistatus(&out, ""))
    }

    async fn sync_collection(&self, root: &Element) -> DavResult<Response> {
        let cal = self.report_calendar().await?;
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
        let since = if token.is_empty() {
            None
        } else {
            let rest = token
                .strip_prefix("urn:rustpost:sync:")
                .ok_or_else(invalid)?;
            let (id, modseq) = rest.split_once(':').ok_or_else(invalid)?;
            if id.parse::<i64>().ok() != Some(cal.view.id) {
                return Err(invalid());
            }
            Some(modseq.parse::<i64>().map_err(|_| invalid())?)
        };
        let limit = root
            .child(DAV, "limit")
            .and_then(|l| l.child(DAV, "nresults"))
            .and_then(|n| n.text().parse::<usize>().ok())
            .unwrap_or(MAX_SYNC_PAGE)
            .clamp(1, MAX_SYNC_PAGE);
        let page = match self
            .cals()?
            .changes(&self.actor, cal.view.owner, cal.view.id, since, limit)
            .await
        {
            Ok(page) => page,
            Err(CalendarError::PreconditionFailed) => return Err(invalid()),
            Err(error) => return Err(self.fail(error)),
        };
        let prop = root.child(DAV, "prop");
        let want = prop
            .map(Want::of)
            .unwrap_or(Want::Props(vec![name(DAV, "getetag")]));
        let mut out = String::new();
        if want.needs_text() {
            let names: Vec<String> = page
                .changed
                .iter()
                .map(|m| m.resource_name.clone())
                .collect();
            let mut objects = Vec::new();
            for chunk in names.chunks(500) {
                objects.extend(
                    self.cals()?
                        .objects_by_names(&self.actor, cal.view.owner, cal.view.id, chunk)
                        .await
                        .map_err(|e| self.fail(e))?,
                );
            }
            for object in objects {
                out.push_str(&self.object_response(&cal, object, &want, None));
            }
        } else {
            for meta in page.changed {
                let href = format!("{}{}", cal.href, path::encode(&meta.resource_name));
                let resource = Resource::Object {
                    cal: cal.clone(),
                    meta,
                    text: None,
                    scheduling: None,
                };
                out.push_str(&prop_response(self, &href, &resource, &want));
            }
        }
        for removed in page.removed {
            let href = format!("{}{}", cal.href, path::encode(&removed));
            out.push_str(&status_response(&href, StatusCode::NOT_FOUND));
        }
        let token = format!("urn:rustpost:sync:{}:{}", cal.view.id, page.token);
        if page.more {
            out.push_str(&status_response(
                &cal.href,
                StatusCode::INSUFFICIENT_STORAGE,
            ));
        }
        Ok(multistatus(
            &out,
            &format!("<D:sync-token>{}</D:sync-token>", xml::escape(&token)),
        ))
    }

    async fn free_busy_query(&self, root: &Element) -> DavResult<Response> {
        let cal = self.report_calendar().await?;
        let range = root
            .child(CALDAV, "time-range")
            .ok_or_else(DavError::bad_request)?;
        let (from, to) = time_range(range)?;
        let periods = match self
            .cals()?
            .calendar_free_busy(&self.actor, cal.view.owner, cal.view.id, from, to)
            .await
        {
            Ok(periods) => periods,
            Err(CalendarError::Refused(Refusal::TooLarge)) => {
                return Err(DavError::forbidden("<C:max-date-time/>"));
            }
            Err(error) => return Err(self.fail(error)),
        };
        let body = vfreebusy(None, None, None, from, to, &periods);
        Ok((
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/calendar; charset=utf-8")],
            body,
        )
            .into_response())
    }

    /// Values for expand-property: a property of a principal, with the
    /// hrefs it holds expanded when the request nests properties.
    async fn expand_property(&self, root: &Element) -> DavResult<Response> {
        let account = match self.target()? {
            Path::Principal(account) => account,
            _ => self.me.id,
        };
        let resource = self
            .principal_resource(account)
            .await?
            .ok_or(DavError::Status(StatusCode::NOT_FOUND))?;
        let href = path::principal(account);
        let mut found = String::new();
        for property in root.children_named(DAV, "property") {
            let ns = property.attr("namespace").unwrap_or(DAV);
            let Some(local) = property.attr("name") else {
                continue;
            };
            let value = crate::props::value(self.me, &resource, ns, local).unwrap_or_default();
            let nested: Vec<&Element> = property.children_named(DAV, "property").collect();
            let inner = if nested.is_empty() {
                value
            } else {
                let mut expanded = String::new();
                for target in hrefs_in(&value) {
                    let Some(Path::Principal(other)) = Path::parse(&target) else {
                        continue;
                    };
                    let Some(other_resource) = self.principal_resource(other).await? else {
                        continue;
                    };
                    let names = nested
                        .iter()
                        .filter_map(|p| {
                            Some(name(p.attr("namespace").unwrap_or(DAV), p.attr("name")?))
                        })
                        .collect();
                    expanded.push_str(&prop_response(
                        self,
                        &target,
                        &other_resource,
                        &Want::Props(names),
                    ));
                }
                expanded
            };
            found.push_str(&xml::element(ns, local, &inner));
        }
        let response = format!(
            "<D:response>{}<D:propstat><D:prop>{found}</D:prop><D:status>{}</D:status></D:propstat></D:response>",
            xml::href(&href),
            crate::status_line(StatusCode::OK)
        );
        Ok(multistatus(&response, ""))
    }

    async fn principal_search(&self, root: &Element) -> DavResult<Response> {
        if !matches!(self.target()?, Path::Principals | Path::Principal(_)) {
            return Err(DavError::forbidden("<D:supported-report/>"));
        }
        let any = root.attr("test") == Some("anyof");
        let mut results: Option<Vec<Account>> = None;
        for search in root.children_named(DAV, "property-search") {
            let raw = search.child(DAV, "match").map(Element::text).unwrap_or("");
            let text = raw
                .strip_prefix("mailto:")
                .or_else(|| raw.strip_prefix("MAILTO:"))
                .unwrap_or(raw);
            let found = self
                .cals()?
                .search_principals(&self.actor, text, MAX_PRINCIPALS)
                .await
                .map_err(|e| self.fail(e))?;
            results = Some(match results {
                None => found,
                Some(previous) if any => {
                    let mut merged = previous;
                    for account in found {
                        if !merged.iter().any(|a| a.id == account.id) {
                            merged.push(account);
                        }
                    }
                    merged
                }
                Some(previous) => previous
                    .into_iter()
                    .filter(|a| found.iter().any(|f| f.id == a.id))
                    .collect(),
            });
        }
        let want = root
            .child(DAV, "prop")
            .map(Want::of)
            .unwrap_or(Want::Props(vec![name(DAV, "displayname")]));
        let mut out = String::new();
        for account in results
            .unwrap_or_default()
            .into_iter()
            .take(MAX_PRINCIPALS as usize)
        {
            if let Some(resource) = self.principal_resource(account.id).await? {
                out.push_str(&prop_response(
                    self,
                    &path::principal(account.id),
                    &resource,
                    &want,
                ));
            }
        }
        Ok(multistatus(&out, ""))
    }

    fn search_property_set(&self) -> Response {
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:principal-search-property-set {}>\
             <D:principal-search-property><D:prop><D:displayname/></D:prop>\
             <D:description xml:lang=\"en\">Display name</D:description></D:principal-search-property>\
             <D:principal-search-property><D:prop><C:calendar-user-address-set/></D:prop>\
             <D:description xml:lang=\"en\">Email address</D:description></D:principal-search-property>\
             </D:principal-search-property-set>",
            xml::NAMESPACES
        );
        (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
            body,
        )
            .into_response()
    }

    /// POST to the outbox: a VFREEBUSY request, answered per attendee.
    pub(crate) async fn post(&self, body: &Bytes) -> DavResult<Response> {
        let Path::Outbox(account) = self.target()? else {
            return Err(DavError::Status(StatusCode::METHOD_NOT_ALLOWED));
        };
        self.own(account)?;
        let invalid = || DavError::forbidden("<C:valid-scheduling-message/>");
        let text = std::str::from_utf8(body).map_err(|_| invalid())?;
        let request = rp_ical::parse(&normalize(text), &Limits::STORED).map_err(|_| invalid())?;
        if !request
            .method()
            .is_some_and(|m| m.eq_ignore_ascii_case("REQUEST"))
        {
            return Err(invalid());
        }
        let query = request
            .root
            .children_named("VFREEBUSY")
            .next()
            .ok_or_else(invalid)?;
        let addresses = self
            .cals()?
            .addresses(self.me.id)
            .await
            .map_err(|e| self.fail(e))?;
        let organizer = query
            .value("ORGANIZER")
            .and_then(value::cal_address)
            .filter(|o| addresses.contains(o))
            .ok_or_else(|| DavError::forbidden("<C:organizer-allowed/>"))?;
        let when = |name: &str| {
            query
                .prop(name)
                .and_then(DateOrDateTime::from_line)
                .map(|d| tz::instant(&d, &request, &TimeZone::UTC))
        };
        let (from, to) = (
            when("DTSTART").ok_or_else(invalid)?,
            when("DTEND").ok_or_else(invalid)?,
        );
        let uid = query.value("UID").map(str::to_owned);
        let mut responses = String::new();
        for attendee in query.props("ATTENDEE") {
            let recipient = attendee.value.trim().to_owned();
            let address = value::cal_address(&recipient);
            let busy = match &address {
                Some(address) => match self
                    .cals()?
                    .free_busy(&self.actor, address, from, to, None)
                    .await
                {
                    Ok(found) => found,
                    Err(CalendarError::Refused(Refusal::TooLarge)) => {
                        return Err(DavError::forbidden("<C:max-date-time/>"));
                    }
                    Err(error) => return Err(self.fail(error)),
                },
                None => None,
            };
            let (status, data) = match busy {
                Some(periods) => (
                    "2.0;Success",
                    format!(
                        "<C:calendar-data>{}</C:calendar-data>",
                        xml::escape(&vfreebusy(
                            Some(&organizer),
                            Some(&recipient),
                            uid.as_deref(),
                            from,
                            to,
                            &periods
                        ))
                    ),
                ),
                None => ("3.7;Invalid calendar user", String::new()),
            };
            responses.push_str(&format!(
                "<C:response><C:recipient>{}</C:recipient><C:request-status>{status}</C:request-status>{data}</C:response>",
                xml::href(&recipient)
            ));
        }
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<C:schedule-response {}>{responses}</C:schedule-response>",
            xml::NAMESPACES
        );
        Ok((
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
            body,
        )
            .into_response())
    }
}

/// The hrefs inside a property value.
fn hrefs_in(value: &str) -> Vec<String> {
    let wrapped = format!("<x xmlns:D=\"DAV:\">{value}</x>");
    xml::parse(&wrapped)
        .map(|root| {
            root.children_named(DAV, "href")
                .map(|h| h.text().to_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// A VFREEBUSY: a reply to an outbox request when `organizer` is given,
/// else the answer to a free-busy-query.
fn vfreebusy(
    organizer: Option<&str>,
    attendee: Option<&str>,
    uid: Option<&str>,
    from: i64,
    to: i64,
    periods: &[Period],
) -> String {
    let mut object = IcalObject::new();
    let mut freebusy = Component::new("VFREEBUSY");
    if organizer.is_some() {
        object.root.push(Line::new("METHOD", "REPLY"));
    }
    if let Some(uid) = uid {
        freebusy.push(Line::new("UID", uid));
    }
    let now = rp_ical::jiff::Timestamp::now().as_second();
    freebusy.push(Line::new("DTSTAMP", format_utc(now)));
    freebusy.push(Line::new("DTSTART", format_utc(from)));
    freebusy.push(Line::new("DTEND", format_utc(to)));
    if let Some(organizer) = organizer {
        freebusy.push(Line::new("ORGANIZER", value::mailto(organizer)));
    }
    if let Some(attendee) = attendee {
        freebusy.push(Line::new("ATTENDEE", attendee));
    }
    for period in periods {
        let line = Line::new(
            "FREEBUSY",
            format!("{}/{}", format_utc(period.start), format_utc(period.end)),
        );
        let line = match period.busy {
            Busy::Confirmed => line.with_param("FBTYPE", "BUSY"),
            other => line.with_param("FBTYPE", other.fbtype()),
        };
        freebusy.push(line);
    }
    object.root.children.push(freebusy);
    object.to_text()
}
