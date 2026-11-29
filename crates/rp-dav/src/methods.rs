//! The methods of docs/calendar.md 4.3, except REPORT.

use crate::path::{self, Collection, Path};
use crate::props::{self, Cal, Name, Resource, name};
use crate::xml::{self, APPLE, CALDAV, DAV, Element};
use crate::{Ctx, DavError, DavResult, multistatus, status_line};
use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rp_calendar::{
    Access, Availability, CalendarChange, CalendarError, NewCalendar, Precondition, PutOptions,
    Refusal, StoredObject,
};
use rp_ical::Limits;

/// What a PROPFIND (or a report's `D:prop`) asks for.
pub(crate) enum Want {
    Props(Vec<Name>),
    AllProp(Vec<Name>),
    PropName,
}

impl Want {
    pub(crate) fn of(prop: &Element) -> Want {
        Want::Props(prop.children.iter().map(|c| name(&c.ns, &c.name)).collect())
    }

    /// Whether answering needs the object's text.
    pub(crate) fn needs_text(&self) -> bool {
        match self {
            Want::Props(names) => names
                .iter()
                .any(|(ns, n)| ns == CALDAV && (n == "calendar-data" || n == "schedule-tag")),
            _ => false,
        }
    }
}

/// One `D:response` with its propstats.
pub(crate) fn prop_response(ctx: &Ctx<'_>, href: &str, resource: &Resource, want: &Want) -> String {
    let mut found = String::new();
    let mut missing = String::new();
    match want {
        Want::Props(names) => {
            for (ns, n) in names {
                match props::value(ctx.me, resource, ns, n) {
                    Some(inner) => found.push_str(&xml::element(ns, n, &inner)),
                    None => missing.push_str(&xml::element(ns, n, "")),
                }
            }
        }
        Want::AllProp(include) => {
            let mut names = props::allprop(resource);
            names.extend(include.iter().cloned());
            for (ns, n) in names {
                if let Some(inner) = props::value(ctx.me, resource, &ns, &n) {
                    found.push_str(&xml::element(&ns, &n, &inner));
                }
            }
        }
        Want::PropName => {
            for (ns, n) in props::propnames(ctx.me, resource) {
                found.push_str(&xml::element(&ns, &n, ""));
            }
        }
    }
    let mut out = format!("<D:response>{}", xml::href(href));
    for (props, code) in [(found, StatusCode::OK), (missing, StatusCode::NOT_FOUND)] {
        if !props.is_empty() {
            out.push_str(&format!(
                "<D:propstat><D:prop>{props}</D:prop><D:status>{}</D:status></D:propstat>",
                status_line(code)
            ));
        }
    }
    if !out.contains("<D:propstat>") {
        out.push_str(&format!(
            "<D:propstat><D:prop/><D:status>{}</D:status></D:propstat>",
            status_line(StatusCode::OK)
        ));
    }
    out.push_str("</D:response>");
    out
}

/// A response with only a status, for an href that is not there.
pub(crate) fn status_response(href: &str, code: StatusCode) -> String {
    format!(
        "<D:response>{}<D:status>{}</D:status></D:response>",
        xml::href(href),
        status_line(code)
    )
}

pub(crate) fn object_resource(cal: &Cal, object: StoredObject) -> Resource {
    Resource::Object {
        cal: cal.clone(),
        scheduling: Some(object.ical.is_scheduling()),
        text: Some(object.ical.to_text()),
        meta: object.meta,
    }
}

pub(crate) fn parse_body(body: &Bytes) -> DavResult<Option<Element>> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let text = std::str::from_utf8(body).map_err(|_| DavError::bad_request())?;
    xml::parse(text)
        .map(Some)
        .map_err(|_| DavError::bad_request())
}

/// The text of a request body; 403 when it is not UTF-8.
fn calendar_text(body: &Bytes) -> DavResult<&str> {
    std::str::from_utf8(body).map_err(|_| DavError::forbidden("<C:valid-calendar-data/>"))
}

/// CRLF line ends and a final CRLF: what we store for unchanged input.
pub(crate) fn normalize(text: &str) -> String {
    let lf = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = lf.replace('\n', "\r\n");
    if !out.ends_with("\r\n") {
        out.push_str("\r\n");
    }
    out
}

/// `#RGB`, `#RRGGBB` or `#RRGGBBAA` to `#RRGGBB`.
fn color_from_apple(value: &str) -> Option<String> {
    let hex = value.trim().strip_prefix('#')?;
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let full = match hex.len() {
        3 => hex.chars().flat_map(|c| [c, c]).collect(),
        6 | 8 => hex[..6].to_owned(),
        _ => return None,
    };
    Some(format!("#{}", full.to_ascii_uppercase()))
}

/// The IANA zone of a `C:calendar-timezone` value.
fn zone_from_vtimezone(text: &str) -> Option<String> {
    let object = rp_ical::parse(&normalize(text), &Limits::STORED).ok()?;
    let tzid = object.timezones().next()?.value("TZID")?.to_owned();
    rp_ical::tz::resolve(&tzid, &object).iana
}

impl Ctx<'_> {
    pub(crate) fn depth(&self) -> DavResult<u8> {
        match self.header("depth") {
            None | Some("0") => Ok(0),
            Some("1") | Some("1,noroot") => Ok(1),
            Some(d) if d.eq_ignore_ascii_case("infinity") => {
                Err(DavError::forbidden("<D:propfind-finite-depth/>"))
            }
            Some(_) => Err(DavError::bad_request()),
        }
    }

    /// The resources a PROPFIND reaches: the target, and its children at
    /// Depth 1.
    async fn reach(&self, depth: u8, needs_text: bool) -> DavResult<Vec<(String, Resource)>> {
        let mut out = Vec::new();
        match self.target()? {
            Path::Root => {
                out.push((path::ROOT.to_owned(), Resource::Root));
                if depth == 1 {
                    out.push((path::PRINCIPALS.to_owned(), Resource::Principals));
                    out.push((path::CALENDARS.to_owned(), Resource::CalendarsRoot));
                }
            }
            Path::Principals => {
                out.push((path::PRINCIPALS.to_owned(), Resource::Principals));
                if depth == 1
                    && let Some(me) = self.principal_resource(self.me.id).await?
                {
                    out.push((path::principal(self.me.id), me));
                }
            }
            Path::Principal(account) => {
                let resource = self
                    .principal_resource(account)
                    .await?
                    .ok_or(DavError::Status(StatusCode::NOT_FOUND))?;
                out.push((path::principal(account), resource));
            }
            Path::CalendarsRoot => {
                out.push((path::CALENDARS.to_owned(), Resource::CalendarsRoot));
                if depth == 1 {
                    out.push((path::home(self.me.id), Resource::Home));
                }
            }
            Path::Home(account) => {
                self.own(account)?;
                out.push((path::home(account), Resource::Home));
                if depth == 1 {
                    out.push((path::inbox(account), self.inbox_resource().await?));
                    out.push((path::outbox(account), Resource::Outbox));
                    for cal in self.home_calendars().await? {
                        out.push((cal.href.clone(), Resource::Calendar(cal)));
                    }
                }
            }
            Path::Inbox(account) => {
                self.own(account)?;
                out.push((path::inbox(account), self.inbox_resource().await?));
            }
            Path::Outbox(account) => {
                self.own(account)?;
                out.push((path::outbox(account), Resource::Outbox));
            }
            Path::Collection(account, collection) => {
                let cal = self
                    .calendar(account, &collection)
                    .await?
                    .ok_or(DavError::Status(StatusCode::NOT_FOUND))?;
                out.push((cal.href.clone(), Resource::Calendar(cal.clone())));
                if depth == 1 {
                    out.extend(self.children(&cal, needs_text).await?);
                }
            }
            Path::Object(account, collection, name) => {
                let cal = self
                    .calendar(account, &collection)
                    .await?
                    .ok_or(DavError::Status(StatusCode::NOT_FOUND))?;
                let object = self
                    .cals()?
                    .object_by_name(&self.actor, cal.view.owner, cal.view.id, &name)
                    .await
                    .map_err(|e| self.fail(e))?;
                let href = path::object(account, &collection, &name);
                out.push((href, object_resource(&cal, object)));
            }
            // CardDAV paths are answered by the carddav module.
            _ => return Err(DavError::Status(StatusCode::NOT_FOUND)),
        }
        Ok(out)
    }

    /// The objects of a calendar as resources, with their text when asked.
    pub(crate) async fn children(
        &self,
        cal: &Cal,
        needs_text: bool,
    ) -> DavResult<Vec<(String, Resource)>> {
        let metas = self
            .cals()?
            .list(&self.actor, cal.view.owner, cal.view.id)
            .await
            .map_err(|e| self.fail(e))?;
        let mut out = Vec::new();
        if needs_text {
            let names: Vec<String> = metas.iter().map(|m| m.resource_name.clone()).collect();
            for chunk in names.chunks(500) {
                let objects = self
                    .cals()?
                    .objects_by_names(&self.actor, cal.view.owner, cal.view.id, chunk)
                    .await
                    .map_err(|e| self.fail(e))?;
                for object in objects {
                    let href = format!("{}{}", cal.href, path::encode(&object.meta.resource_name));
                    out.push((href, object_resource(cal, object)));
                }
            }
            out.sort_by(|a, b| a.0.cmp(&b.0));
        } else {
            for meta in metas {
                let href = format!("{}{}", cal.href, path::encode(&meta.resource_name));
                out.push((
                    href,
                    Resource::Object {
                        cal: cal.clone(),
                        meta,
                        text: None,
                        scheduling: None,
                    },
                ));
            }
        }
        Ok(out)
    }

    pub(crate) async fn propfind(&self, body: &Bytes) -> DavResult<Response> {
        let depth = self.depth()?;
        let want = match parse_body(body)? {
            None => Want::AllProp(Vec::new()),
            Some(root) if root.is(DAV, "propfind") => {
                if let Some(prop) = root.child(DAV, "prop") {
                    Want::of(prop)
                } else if root.child(DAV, "propname").is_some() {
                    Want::PropName
                } else if root.child(DAV, "allprop").is_some() {
                    let include = root
                        .child(DAV, "include")
                        .map(|i| i.children.iter().map(|c| name(&c.ns, &c.name)).collect())
                        .unwrap_or_default();
                    Want::AllProp(include)
                } else {
                    return Err(DavError::bad_request());
                }
            }
            Some(_) => return Err(DavError::bad_request()),
        };
        let reached = self.reach(depth, want.needs_text()).await?;
        let responses: String = reached
            .iter()
            .map(|(href, resource)| prop_response(self, href, resource, &want))
            .collect();
        Ok(multistatus(&responses, ""))
    }

    pub(crate) async fn proppatch(&self, body: &Bytes) -> DavResult<Response> {
        let root = parse_body(body)?.ok_or_else(DavError::bad_request)?;
        if !root.is(DAV, "propertyupdate") {
            return Err(DavError::bad_request());
        }
        // (property, value: None for remove)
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
        let target = self.target()?;
        let href = self.path.to_owned();
        let mut ok: Vec<&Element> = Vec::new();
        let mut refused: Vec<&Element> = Vec::new();
        match target {
            Path::Collection(account, collection) => {
                let cal = self
                    .calendar(account, &collection)
                    .await?
                    .ok_or(DavError::Status(StatusCode::NOT_FOUND))?;
                let owner = cal.view.access == Access::Owner;
                let mut change = CalendarChange::default();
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
                        (APPLE, "calendar-color", true) => match color_from_apple(text) {
                            Some(color) => {
                                change.color = Some(Some(color));
                                true
                            }
                            None => false,
                        },
                        (APPLE, "calendar-color", false) => {
                            change.color = Some(None);
                            true
                        }
                        (APPLE, "calendar-order", true) => match text.parse::<i64>() {
                            Ok(order) => {
                                change.sort_order =
                                    Some(order.clamp(0, i64::from(u32::MAX)) as u32);
                                true
                            }
                            Err(_) => false,
                        },
                        (APPLE, "calendar-order", false) => {
                            change.sort_order = Some(0);
                            true
                        }
                        (CALDAV, "calendar-description", set) if owner => {
                            change.description = Some(set.then(|| text.to_owned()));
                            true
                        }
                        (CALDAV, "calendar-timezone", true) if owner => {
                            match zone_from_vtimezone(&p.text) {
                                Some(zone) => {
                                    change.time_zone = Some(Some(zone));
                                    true
                                }
                                None => false,
                            }
                        }
                        (CALDAV, "calendar-timezone", false) if owner => {
                            change.time_zone = Some(None);
                            true
                        }
                        (CALDAV, "schedule-calendar-transp", true) if owner => {
                            if p.child(CALDAV, "transparent").is_some() {
                                change.availability = Some(Availability::None);
                                true
                            } else if p.child(CALDAV, "opaque").is_some() {
                                change.availability = Some(Availability::All);
                                true
                            } else {
                                false
                            }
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
                    && let Err(error) = self
                        .cals()?
                        .update_calendar(&self.actor, cal.view.owner, cal.view.id, change)
                        .await
                {
                    match error {
                        CalendarError::Forbidden | CalendarError::Refused(_) => {
                            refused.append(&mut ok);
                        }
                        other => return Err(self.fail(other)),
                    }
                }
            }
            Path::Inbox(account) => {
                self.own(account)?;
                for (p, set) in &updates {
                    let mut accepted = false;
                    if p.is(CALDAV, "schedule-default-calendar-URL")
                        && *set
                        && let Some(target) = p.child(DAV, "href")
                        && let Some(Path::Collection(home, collection)) =
                            Path::parse(path::path_of(target.text()))
                        && let Some(cal) = self.calendar(home, &collection).await?
                        && cal.view.access == Access::Owner
                    {
                        self.cals()?
                            .set_default_calendar(&self.actor, cal.view.id)
                            .await
                            .map_err(|e| self.fail(e))?;
                        accepted = true;
                    }
                    if accepted {
                        ok.push(p)
                    } else {
                        refused.push(p)
                    }
                }
            }
            Path::Object(..)
            | Path::Home(_)
            | Path::Outbox(_)
            | Path::Principal(_)
            | Path::Root
            | Path::Principals
            | Path::CalendarsRoot => {
                if let Path::Home(account) | Path::Outbox(account) = target {
                    self.own(account)?;
                }
                refused = updates.iter().map(|(p, _)| *p).collect();
            }
            _ => refused = updates.iter().map(|(p, _)| *p).collect(),
        }
        let mut response = format!("<D:response>{}", xml::href(&href));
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

    /// MKCALENDAR, or extended MKCOL (RFC 5689) when `mkcol`.
    pub(crate) async fn mkcalendar(&self, body: &Bytes, mkcol: bool) -> DavResult<Response> {
        let Path::Collection(account, collection) = self.target()? else {
            return Err(match self.target()? {
                Path::Object(..) => DavError::Status(StatusCode::CONFLICT),
                _ => DavError::Status(StatusCode::METHOD_NOT_ALLOWED),
            });
        };
        self.own(account)?;
        let Collection::Own(slug) = &collection else {
            return Err(DavError::Status(StatusCode::FORBIDDEN));
        };
        if self.calendar(account, &collection).await?.is_some() {
            return Err(DavError::Status(StatusCode::METHOD_NOT_ALLOWED));
        }
        if !rp_calendar::valid_slug(slug) {
            return Err(DavError::Status(StatusCode::FORBIDDEN));
        }
        let root = parse_body(body)?;
        let (outer_ns, outer) = if mkcol {
            (DAV, "mkcol")
        } else {
            (CALDAV, "mkcalendar")
        };
        let mut props: Vec<&Element> = Vec::new();
        if let Some(root) = &root {
            if !root.is(outer_ns, outer) {
                return Err(DavError::bad_request());
            }
            for set in root.children_named(DAV, "set") {
                for prop in set.children_named(DAV, "prop") {
                    props.extend(prop.children.iter());
                }
            }
        }
        if mkcol {
            let calendar = props
                .iter()
                .any(|p| p.is(DAV, "resourcetype") && p.child(CALDAV, "calendar").is_some());
            if !calendar {
                return Err(DavError::Status(StatusCode::FORBIDDEN));
            }
        }
        let mut new = NewCalendar::named(slug);
        new.slug = Some(slug.clone());
        for p in props {
            match (p.ns.as_str(), p.name.as_str()) {
                (DAV, "displayname") if !p.text().is_empty() => new.name = p.text().to_owned(),
                (CALDAV, "calendar-description") => new.description = Some(p.text().to_owned()),
                (APPLE, "calendar-color") => new.color = color_from_apple(p.text()),
                (APPLE, "calendar-order") => {
                    new.sort_order = p.text().parse::<u32>().unwrap_or(0);
                }
                (CALDAV, "calendar-timezone") => new.time_zone = zone_from_vtimezone(&p.text),
                (CALDAV, "schedule-calendar-transp") => {
                    if p.child(CALDAV, "transparent").is_some() {
                        new.availability = Availability::None;
                    }
                }
                (CALDAV, "supported-calendar-component-set") => {
                    let events = p.children_named(CALDAV, "comp").any(|c| {
                        c.attr("name")
                            .is_some_and(|n| n.eq_ignore_ascii_case("VEVENT"))
                    });
                    if !events {
                        return Err(DavError::Status(StatusCode::FORBIDDEN));
                    }
                }
                _ => {}
            }
        }
        match self.cals()?.create_calendar(&self.actor, new).await {
            Ok(_) => Ok((StatusCode::CREATED, [(header::CONTENT_LENGTH, "0")]).into_response()),
            Err(CalendarError::PreconditionFailed) => {
                Err(DavError::Status(StatusCode::METHOD_NOT_ALLOWED))
            }
            Err(CalendarError::Refused(Refusal::TooManyCalendars)) => {
                Err(DavError::forbidden("<D:quota-not-exceeded/>"))
            }
            Err(CalendarError::Refused(_)) => Err(DavError::Status(StatusCode::FORBIDDEN)),
            Err(error) => Err(self.fail(error)),
        }
    }

    /// The object at the request path, with its calendar.
    async fn located_object(&self) -> DavResult<(Cal, String)> {
        match self.target()? {
            Path::Object(account, collection, name) => {
                let cal = self
                    .calendar(account, &collection)
                    .await?
                    .ok_or(DavError::Status(StatusCode::NOT_FOUND))?;
                Ok((cal, name))
            }
            Path::Collection(..)
            | Path::Home(_)
            | Path::Inbox(_)
            | Path::Outbox(_)
            | Path::Root
            | Path::Principals
            | Path::Principal(_)
            | Path::CalendarsRoot => Err(DavError::Status(StatusCode::METHOD_NOT_ALLOWED)),
            _ => Err(DavError::Status(StatusCode::NOT_FOUND)),
        }
    }

    pub(crate) async fn get(&self, head: bool) -> DavResult<Response> {
        let (cal, name) = self.located_object().await?;
        let object = self
            .cals()?
            .object_by_name(&self.actor, cal.view.owner, cal.view.id, &name)
            .await
            .map_err(|e| self.fail(e))?;
        let etag = object.meta.etag();
        let mut headers = vec![
            (header::ETAG, etag.clone()),
            (
                header::LAST_MODIFIED,
                props::http_date(object.meta.updated_at),
            ),
        ];
        if object.ical.is_scheduling() {
            headers.push((
                header::HeaderName::from_static("schedule-tag"),
                object.meta.schedule_tag(),
            ));
        }
        if self
            .header("if-none-match")
            .is_some_and(|tags| tags.split(',').any(|t| t.trim() == etag || t.trim() == "*"))
        {
            let mut response = StatusCode::NOT_MODIFIED.into_response();
            for (name, value) in headers {
                if let Ok(value) = HeaderValue::from_str(&value) {
                    response.headers_mut().insert(name, value);
                }
            }
            return Ok(response);
        }
        let text = object.ical.to_text();
        let mut response = if head {
            let mut response = Response::new(Body::empty());
            if let Ok(length) = HeaderValue::from_str(&text.len().to_string()) {
                response
                    .headers_mut()
                    .insert(header::CONTENT_LENGTH, length);
            }
            response
        } else {
            Response::new(Body::from(text))
        };
        let response_headers = response.headers_mut();
        response_headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/calendar; charset=utf-8; component=VEVENT"),
        );
        for (name, value) in headers {
            if let Ok(value) = HeaderValue::from_str(&value) {
                response_headers.insert(name, value);
            }
        }
        Ok(response)
    }

    fn precondition(&self) -> Precondition {
        if let Some(tag) = self.header("if-schedule-tag-match") {
            return Precondition::IfScheduleTagMatch(tag.to_owned());
        }
        if let Some(tags) = self.header("if-match") {
            return Precondition::IfMatch(tags.to_owned());
        }
        if self.header("if-none-match") == Some("*") {
            return Precondition::IfNoneMatch;
        }
        Precondition::None
    }

    /// The href of an object by id, for UID conflicts.
    async fn href_of_object(&self, owner: rp_calendar::AccountId, id: &str) -> Option<String> {
        let id = id.parse().ok()?;
        let object = self
            .cals()
            .ok()?
            .object(&self.actor, owner, id)
            .await
            .ok()?;
        let view = self
            .cals()
            .ok()?
            .calendar(&self.actor, owner, object.meta.calendar)
            .await
            .ok()?;
        let cal = self.cal_of(view);
        Some(format!(
            "{}{}",
            cal.href,
            path::encode(&object.meta.resource_name)
        ))
    }

    pub(crate) async fn put(&self, body: &Bytes) -> DavResult<Response> {
        let Path::Object(account, collection, name) = self.target()? else {
            return Err(DavError::Status(StatusCode::METHOD_NOT_ALLOWED));
        };
        self.own(account)?;
        let cal = self
            .calendar(account, &collection)
            .await?
            .ok_or(DavError::Status(StatusCode::CONFLICT))?;
        if let Some(kind) = self.header("content-type") {
            let essence = kind.split(';').next().unwrap_or("").trim();
            if !essence.eq_ignore_ascii_case("text/calendar") {
                return Err(DavError::Condition(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "<C:supported-calendar-data/>".into(),
                ));
            }
        }
        let text = calendar_text(body)?;
        let object = rp_ical::parse(text, &Limits::STORED).map_err(|e| DavError::ical(&e))?;
        let identical = object.to_text() == normalize(text);
        let scheduling = object.is_scheduling();
        let options = PutOptions::with(self.precondition());
        let owner = cal.view.owner;
        let result = self
            .cals()?
            .put(&self.actor, owner, cal.view.id, &name, object, options)
            .await;
        let result = match result {
            Ok(result) => result,
            Err(CalendarError::Refused(Refusal::UidConflict { existing })) => {
                let href = self
                    .href_of_object(owner, &existing)
                    .await
                    .unwrap_or_default();
                return Err(DavError::forbidden(&format!(
                    "<C:no-uid-conflict>{}</C:no-uid-conflict>",
                    xml::href(&href)
                )));
            }
            Err(CalendarError::Refused(Refusal::UidInOtherCalendar { existing })) => {
                let href = self
                    .href_of_object(owner, &existing)
                    .await
                    .unwrap_or_default();
                return Err(DavError::forbidden(&format!(
                    "<C:unique-scheduling-object-resource>{}</C:unique-scheduling-object-resource>",
                    xml::href(&href)
                )));
            }
            Err(CalendarError::Refused(Refusal::UidChanged)) => {
                return Err(DavError::forbidden(&format!(
                    "<C:no-uid-conflict>{}</C:no-uid-conflict>",
                    xml::href(&path::object(account, &collection, &name))
                )));
            }
            Err(CalendarError::Refused(Refusal::InvalidName)) => {
                return Err(DavError::Status(StatusCode::FORBIDDEN));
            }
            Err(error) => return Err(self.fail(error)),
        };
        let code = if result.created {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        };
        let mut response = (code, [(header::CONTENT_LENGTH, "0")]).into_response();
        let headers = response.headers_mut();
        if !result.rewritten
            && identical
            && let Ok(etag) = HeaderValue::from_str(&result.meta.etag())
        {
            headers.insert(header::ETAG, etag);
        }
        if scheduling && let Ok(tag) = HeaderValue::from_str(&result.meta.schedule_tag()) {
            headers.insert("schedule-tag", tag);
        }
        Ok(response)
    }

    pub(crate) async fn delete(&self) -> DavResult<Response> {
        let done = || Ok((StatusCode::NO_CONTENT, [(header::CONTENT_LENGTH, "0")]).into_response());
        match self.target()? {
            Path::Object(account, collection, name) => {
                let cal = self
                    .calendar(account, &collection)
                    .await?
                    .ok_or(DavError::Status(StatusCode::NOT_FOUND))?;
                let mut options = PutOptions::with(self.precondition());
                if self
                    .header("schedule-reply")
                    .is_some_and(|v| v.eq_ignore_ascii_case("F"))
                {
                    options.schedule_reply = false;
                }
                self.cals()?
                    .delete(&self.actor, cal.view.owner, cal.view.id, &name, options)
                    .await
                    .map_err(|e| self.fail(e))?;
                done()
            }
            Path::Collection(account, collection) => {
                let cal = self
                    .calendar(account, &collection)
                    .await?
                    .ok_or(DavError::Status(StatusCode::NOT_FOUND))?;
                if cal.view.access == Access::Owner {
                    if cal.view.is_default {
                        return Err(DavError::Status(StatusCode::FORBIDDEN));
                    }
                    self.cals()?
                        .destroy_calendar(&self.actor, cal.view.id, true)
                        .await
                        .map_err(|e| self.fail(e))?;
                } else {
                    let change = CalendarChange {
                        is_subscribed: Some(false),
                        ..CalendarChange::default()
                    };
                    self.cals()?
                        .update_calendar(&self.actor, cal.view.owner, cal.view.id, change)
                        .await
                        .map_err(|e| self.fail(e))?;
                }
                done()
            }
            Path::Home(account) | Path::Inbox(account) | Path::Outbox(account) => {
                self.own(account)?;
                Err(DavError::Status(StatusCode::FORBIDDEN))
            }
            _ => Err(DavError::Status(StatusCode::FORBIDDEN)),
        }
    }

    pub(crate) async fn move_object(&self) -> DavResult<Response> {
        let Path::Object(account, collection, name) = self.target()? else {
            return Err(DavError::Status(StatusCode::FORBIDDEN));
        };
        let source = self
            .calendar(account, &collection)
            .await?
            .ok_or(DavError::Status(StatusCode::NOT_FOUND))?;
        let destination = self
            .header("destination")
            .ok_or_else(DavError::bad_request)?;
        let Some(Path::Object(to_home, to_collection, to_name)) =
            Path::parse(path::path_of(destination))
        else {
            return Err(DavError::Status(StatusCode::FORBIDDEN));
        };
        if to_home != self.me.id {
            return Err(DavError::Status(StatusCode::FORBIDDEN));
        }
        let target = self
            .calendar(to_home, &to_collection)
            .await?
            .ok_or(DavError::Status(StatusCode::CONFLICT))?;
        if target.view.owner != source.view.owner {
            return Err(DavError::Status(StatusCode::FORBIDDEN));
        }
        let precondition = match self.header("if-match") {
            Some(tags) => Precondition::IfMatch(tags.to_owned()),
            None => Precondition::None,
        };
        self.cals()?
            .move_object(
                &self.actor,
                source.view.owner,
                source.view.id,
                &name,
                target.view.id,
                &to_name,
                precondition,
            )
            .await
            .map_err(|e| self.fail(e))?;
        Ok((StatusCode::CREATED, [(header::CONTENT_LENGTH, "0")]).into_response())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colors_and_line_ends() {
        assert_eq!(color_from_apple("#0b6e4fff").as_deref(), Some("#0B6E4F"));
        assert_eq!(color_from_apple("#abc").as_deref(), Some("#AABBCC"));
        assert_eq!(color_from_apple("#ABCDEF").as_deref(), Some("#ABCDEF"));
        assert_eq!(color_from_apple("red"), None);
        assert_eq!(color_from_apple("#12345"), None);
        assert_eq!(normalize("a\nb\r\nc\rd"), "a\r\nb\r\nc\r\nd\r\n");
    }
}
