//! `CalendarEvent/query`, `/get` and `/set` (docs/calendar.md sections
//! 5.4 to 5.6), plus `ParticipantIdentity/*`.

use rp_ical::jiff;

use crate::calendar::{set_failure, state};
use crate::ids;
use crate::jscalendar::{self as js, View};
use crate::request::{
    Args, Ctx, MethodError, MethodResult, check_if_in_state, null_if_empty, opt_bool, opt_ids,
    opt_object, opt_uint, select, set_error,
};
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use rp_calendar::sched::ical as ic;
use rp_calendar::{
    Access, Account, CalendarError, CalendarView, Precondition, PutOptions, StoredObject,
};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

pub(crate) const EVENT_PROPERTIES: &[&str] = &[
    "@type",
    "id",
    "baseEventId",
    "calendarIds",
    "isOrigin",
    "isDraft",
    "uid",
    "created",
    "updated",
    "sequence",
    "title",
    "description",
    "descriptionContentType",
    "showWithoutTime",
    "start",
    "timeZone",
    "duration",
    "status",
    "freeBusyStatus",
    "privacy",
    "locations",
    "recurrenceRule",
    "recurrenceOverrides",
    "recurrenceId",
    "recurrenceIdTimeZone",
    "organizerCalendarAddress",
    "participants",
    "alerts",
    "useDefaultAlerts",
    "relatedTo",
    "utcStart",
    "utcEnd",
];

/// Section 2.6.
const MAX_QUERY_LIMIT: u64 = 500;
const MAX_EXPAND_DAYS: i64 = 366;

pub(crate) async fn mine(ctx: &Ctx<'_>) -> Result<Vec<String>, MethodError> {
    Ok(ctx.calendars().addresses(ctx.account.id).await?)
}

fn zone_arg(args: &Args) -> Result<TimeZone, MethodError> {
    match args.get("timeZone") {
        None | Some(Value::Null) => Ok(TimeZone::UTC),
        Some(Value::String(name)) => TimeZone::get(name)
            .map_err(|_| MethodError::invalid("timeZone is not a known time zone")),
        Some(_) => Err(MethodError::invalid("timeZone must be a string")),
    }
}

/// The base event of a stored object (None without a master).
pub(crate) fn base_json(stored: &StoredObject, view: &View<'_>) -> Option<Map<String, Value>> {
    let master = stored.ical.master()?;
    let mut out = js::event_json(&stored.ical, master, view, true);
    out.insert("id".into(), json!(ids::event(stored.meta.id)));
    out.insert("baseEventId".into(), Value::Null);
    out.insert(
        "calendarIds".into(),
        json!({ ids::calendar(stored.meta.calendar): true }),
    );
    Some(out)
}

/// One instance of a stored object, if `local` is one.
pub(crate) fn instance_full(
    stored: &StoredObject,
    local: DateTime,
    view: &View<'_>,
) -> Option<Map<String, Value>> {
    let object = &stored.ical;
    let known = object
        .overrides()
        .any(|o| ic::recurrence_local(object, o) == Some(local))
        || (object.master().is_some() && rp_ical::recur::is_instance(object, &local));
    if !known {
        return None;
    }
    let mut out = js::instance_json(object, local, view)?;
    out.insert("id".into(), json!(ids::instance(stored.meta.id, local)));
    out.insert(
        "baseEventId".into(),
        match object.master() {
            Some(_) => json!(ids::event(stored.meta.id)),
            None => Value::Null,
        },
    );
    out.insert(
        "calendarIds".into(),
        json!({ ids::calendar(stored.meta.calendar): true }),
    );
    Some(out)
}

/// `utcStart` and `utcEnd` from the JSON times, floating times read in
/// `floating`.
fn utc_times(event: &Map<String, Value>, floating: &TimeZone) -> Option<(i64, i64)> {
    let start = js::parse_local(event.get("start")?.as_str()?)?;
    let zone = match event.get("timeZone") {
        Some(Value::String(name)) if name == "Etc/UTC" => js::Zone::Utc,
        Some(Value::String(name)) => js::Zone::Named(name.clone()),
        _ => js::Zone::Floating,
    };
    let duration = event
        .get("duration")
        .and_then(Value::as_str)
        .and_then(rp_ical::value::Duration::parse)
        .unwrap_or_default();
    let time = js::Time {
        start,
        zone,
        all_day: event.get("showWithoutTime") == Some(&json!(true)),
        days: duration.days,
        seconds: duration.seconds,
    };
    time.instants(floating)
}

fn matches_text(event: &Map<String, Value>, needle: &str) -> bool {
    let needle = needle.to_lowercase();
    let mut haystack = Vec::new();
    for key in ["title", "description"] {
        if let Some(text) = event.get(key).and_then(Value::as_str) {
            haystack.push(text.to_lowercase());
        }
    }
    if let Some(Value::Object(locations)) = event.get("locations") {
        for location in locations.values() {
            if let Some(name) = location.get("name").and_then(Value::as_str) {
                haystack.push(name.to_lowercase());
            }
        }
    }
    haystack.iter().any(|text| text.contains(&needle))
}

struct Filter {
    calendar: Option<i64>,
    after: Option<DateTime>,
    before: Option<DateTime>,
    uid: Option<String>,
    text: Option<String>,
}

fn unsupported_filter(description: &str) -> MethodError {
    MethodError::new("unsupportedFilter", description)
}

fn parse_filter(args: &Args) -> Result<Filter, MethodError> {
    let mut filter = Filter {
        calendar: None,
        after: None,
        before: None,
        uid: None,
        text: None,
    };
    let condition = match args.get("filter") {
        None | Some(Value::Null) => return Ok(filter),
        Some(Value::Object(map)) => map,
        Some(_) => return Err(unsupported_filter("filter must be a FilterCondition")),
    };
    for (key, value) in condition {
        let text = || {
            value
                .as_str()
                .ok_or_else(|| unsupported_filter(&format!("{key} must be a string")))
        };
        match key.as_str() {
            "inCalendar" => {
                filter.calendar = Some(ids::parse_calendar(text()?).unwrap_or(-1));
            }
            "after" => {
                filter.after = Some(
                    js::parse_local(text()?)
                        .ok_or_else(|| MethodError::invalid("after must be a LocalDateTime"))?,
                )
            }
            "before" => {
                filter.before = Some(
                    js::parse_local(text()?)
                        .ok_or_else(|| MethodError::invalid("before must be a LocalDateTime"))?,
                )
            }
            "uid" => filter.uid = Some(text()?.to_owned()),
            "text" => filter.text = Some(text()?.to_owned()),
            other => {
                return Err(unsupported_filter(&format!(
                    "{other} is not a supported filter"
                )));
            }
        }
    }
    if filter.text.is_some() && (filter.after.is_none() || filter.before.is_none()) {
        return Err(unsupported_filter("text needs after and before"));
    }
    Ok(filter)
}

enum Sort {
    Start,
    Uid,
}

fn parse_sort(args: &Args) -> Result<(Sort, bool), MethodError> {
    let unsupported = || MethodError::new("unsupportedSort", "events sort by start or uid");
    match args.get("sort") {
        None | Some(Value::Null) => Ok((Sort::Start, true)),
        Some(Value::Array(list)) if list.len() == 1 => {
            let comparator = list[0].as_object().ok_or_else(unsupported)?;
            let ascending = comparator
                .get("isAscending")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            for key in comparator.keys() {
                if key != "property" && key != "isAscending" {
                    return Err(unsupported());
                }
            }
            match comparator.get("property").and_then(Value::as_str) {
                Some("start") => Ok((Sort::Start, ascending)),
                Some("uid") => Ok((Sort::Uid, ascending)),
                _ => Err(unsupported()),
            }
        }
        Some(Value::Array(list)) if list.is_empty() => Ok((Sort::Start, true)),
        _ => Err(unsupported()),
    }
}

fn instant(local: DateTime, zone: &TimeZone) -> i64 {
    zone.to_ambiguous_timestamp(local)
        .compatible()
        .map(|ts| ts.as_second())
        .unwrap_or(0)
}

pub(crate) async fn query(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let owner = ctx.calendar_account(args)?;
    let filter = parse_filter(args)?;
    let (sort, ascending) = parse_sort(args)?;
    let zone = zone_arg(args)?;
    let expand = opt_bool(args, "expandRecurrences")?;
    let position = opt_uint(args, "position")?.unwrap_or(0) as usize;
    let limit = opt_uint(args, "limit")?
        .unwrap_or(MAX_QUERY_LIMIT)
        .min(MAX_QUERY_LIMIT) as usize;
    let total_wanted = opt_bool(args, "calculateTotal")?;
    let from = filter.after.map(|a| instant(a, &zone));
    let to = filter.before.map(|b| instant(b, &zone));
    if expand {
        let (Some(from), Some(to)) = (from, to) else {
            return Err(MethodError::invalid(
                "expandRecurrences needs after and before",
            ));
        };
        if to - from > MAX_EXPAND_DAYS * 86_400 {
            return Err(MethodError::new(
                "expandDurationTooLarge",
                "at most 366 days",
            ));
        }
    }
    let calendars = ctx.calendars();
    let actor = ctx.actor();
    let views: Vec<CalendarView> = calendars
        .calendars_of(&actor, owner.id)
        .await?
        .into_iter()
        .filter(|c| filter.calendar.is_none_or(|id| id == c.id))
        .collect();
    let calendar_ids: Vec<i64> = views.iter().map(|c| c.id).collect();
    let mine = mine(ctx).await?;
    let view = View {
        mine: &mine,
        sharee: owner.id != ctx.account.id,
    };
    // (sort key, uid, id)
    let mut found: Vec<(i64, String, String)> = Vec::new();
    if expand {
        let (from, to) = (from.unwrap_or(0), to.unwrap_or(0));
        let instances = calendars
            .instances(&actor, owner.id, &calendar_ids, from, to, &zone)
            .await?;
        if instances.len() > rp_calendar::MAX_INSTANCES_PER_REQUEST {
            return Err(MethodError::new(
                "requestTooLarge",
                "too many instances in the range",
            ));
        }
        let mut cache: HashMap<i64, StoredObject> = HashMap::new();
        for (meta, instance) in instances {
            if filter.uid.as_ref().is_some_and(|uid| *uid != meta.uid) {
                continue;
            }
            let recurring = instance.recurrence_id.is_some();
            let id = match instance.recurrence_id {
                Some(local) if recurring => ids::instance(meta.id, local),
                _ => ids::event(meta.id),
            };
            if let Some(needle) = &filter.text {
                if let std::collections::hash_map::Entry::Vacant(slot) = cache.entry(meta.id) {
                    slot.insert(calendars.object(&actor, owner.id, meta.id).await?);
                }
                let stored = &cache[&meta.id];
                let json = match instance.recurrence_id {
                    Some(local) => js::instance_json(&stored.ical, local, &view),
                    None => base_json(stored, &view),
                };
                if !json.is_some_and(|json| matches_text(&json, needle)) {
                    continue;
                }
            }
            found.push((instance.start, meta.uid.clone(), id));
        }
    } else {
        for calendar in &calendar_ids {
            let objects = match (from, to) {
                (Some(from), Some(to)) => {
                    calendars
                        .in_range(&actor, owner.id, *calendar, from, to)
                        .await?
                }
                (from, to) => {
                    let metas = calendars.list(&actor, owner.id, *calendar).await?;
                    let mut out = Vec::new();
                    for meta in metas {
                        let stored = calendars.object(&actor, owner.id, meta.id).await?;
                        let (start, end) = (
                            stored.ical.index(&zone).first_start,
                            stored.ical.index(&zone).last_end,
                        );
                        if from.is_some_and(|f| end.is_some_and(|e| e <= f))
                            || to.is_some_and(|t| start >= t)
                        {
                            continue;
                        }
                        out.push(stored);
                    }
                    out
                }
            };
            for stored in objects {
                if filter
                    .uid
                    .as_ref()
                    .is_some_and(|uid| *uid != stored.meta.uid)
                {
                    continue;
                }
                let mut entries: Vec<(String, Map<String, Value>)> = Vec::new();
                match base_json(&stored, &view) {
                    Some(json) => entries.push((ids::event(stored.meta.id), json)),
                    None => {
                        for component in stored.ical.overrides() {
                            if let Some(local) = ic::recurrence_local(&stored.ical, component)
                                && let Some(json) = js::instance_json(&stored.ical, local, &view)
                            {
                                entries.push((ids::instance(stored.meta.id, local), json));
                            }
                        }
                    }
                }
                for (id, json) in entries {
                    if let Some(needle) = &filter.text
                        && !matches_text(&json, needle)
                    {
                        continue;
                    }
                    let start = utc_times(&json, &zone).map(|(s, _)| s).unwrap_or(0);
                    found.push((start, stored.meta.uid.clone(), id));
                }
            }
        }
    }
    match sort {
        Sort::Start => found.sort_by(|a, b| a.0.cmp(&b.0).then(a.2.cmp(&b.2))),
        Sort::Uid => found.sort_by(|a, b| a.1.cmp(&b.1).then(a.0.cmp(&b.0))),
    }
    if !ascending {
        found.reverse();
    }
    let total = found.len();
    let ids: Vec<String> = found
        .into_iter()
        .skip(position)
        .take(limit)
        .map(|(_, _, id)| id)
        .collect();
    let mut answer = json!({
        "accountId": owner.id.to_string(),
        "queryState": state(ctx, owner, crate::calendar::KIND_EVENT).await?,
        "canCalculateChanges": false,
        "position": position,
        "ids": ids,
    });
    if total_wanted {
        answer["total"] = json!(total);
    }
    Ok(answer)
}

fn filter_overrides(event: &mut Map<String, Value>, args: &Args) -> Result<(), MethodError> {
    let bound = |key: &str| -> Result<Option<String>, MethodError> {
        match args.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(text)) => js::parse_local(text)
                .map(|_| Some(text.clone()))
                .ok_or_else(|| MethodError::invalid(format!("{key} must be a LocalDateTime"))),
            Some(_) => Err(MethodError::invalid(format!(
                "{key} must be a LocalDateTime"
            ))),
        }
    };
    let (before, after) = (
        bound("recurrenceOverridesBefore")?,
        bound("recurrenceOverridesAfter")?,
    );
    if let Some(Value::Object(overrides)) = event.get_mut("recurrenceOverrides") {
        overrides.retain(|key, _| {
            before.as_ref().is_none_or(|b| key < b) && after.as_ref().is_none_or(|a| key >= a)
        });
    }
    Ok(())
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let owner = ctx.calendar_account(args)?;
    let wanted = crate::request::properties(args, "properties", EVENT_PROPERTIES)?;
    let zone = zone_arg(args)?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let wants_utc = wanted
        .as_ref()
        .is_some_and(|w| w.iter().any(|p| p == "utcStart" || p == "utcEnd"));
    if wants_utc
        && wanted
            .as_ref()
            .is_some_and(|w| w.iter().any(|p| p == "recurrenceOverrides"))
    {
        return Err(MethodError::invalid(
            "utcStart and utcEnd cannot come with recurrenceOverrides",
        ));
    }
    let calendars = ctx.calendars();
    let actor = ctx.actor();
    let mine = mine(ctx).await?;
    let view = View {
        mine: &mine,
        sharee: owner.id != ctx.account.id,
    };
    let state = state(ctx, owner, crate::calendar::KIND_EVENT).await?;
    let ids = match ids {
        Some(ids) => ids,
        None => {
            let mut all = Vec::new();
            for calendar in calendars.calendars_of(&actor, owner.id).await? {
                for meta in calendars.list(&actor, owner.id, calendar.id).await? {
                    all.push(ids::event(meta.id));
                }
            }
            crate::check_get_limit(Some(&all))?;
            all
        }
    };
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in ids {
        let Some((number, instance)) = ids::parse_event(&id) else {
            not_found.push(json!(id));
            continue;
        };
        let stored = match calendars.object(&actor, owner.id, number).await {
            Ok(stored) => stored,
            Err(CalendarError::NotFound) => {
                not_found.push(json!(id));
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let event = match instance {
            Some(local) => instance_full(&stored, local, &view),
            None => base_json(&stored, &view),
        };
        let Some(mut event) = event else {
            not_found.push(json!(id));
            continue;
        };
        filter_overrides(&mut event, args)?;
        if wants_utc && let Some((start, end)) = utc_times(&event, &zone) {
            event.insert("utcStart".into(), json!(js::utc_iso(start)));
            event.insert("utcEnd".into(), json!(js::utc_iso(end)));
        }
        let selected = match &wanted {
            Some(wanted) => select(event, Some(wanted)),
            None => {
                event.remove("utcStart");
                event.remove("utcEnd");
                Value::Object(event)
            }
        };
        list.push(selected);
    }
    Ok(json!({
        "accountId": owner.id.to_string(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

// --- CalendarEvent/set -------------------------------------------------------

/// The one calendar of a `calendarIds` value.
fn one_calendar(ctx: &Ctx<'_>, value: &Value) -> Result<i64, Value> {
    let bad = || {
        set_error(
            "invalidProperties",
            "calendarIds names exactly one calendar",
            &["calendarIds"],
        )
    };
    let Value::Object(map) = value else {
        return Err(bad());
    };
    let on: Vec<&String> = map
        .iter()
        .filter(|(_, v)| **v == json!(true))
        .map(|(k, _)| k)
        .collect();
    if on.len() != 1 || map.len() != 1 {
        return Err(bad());
    }
    let resolved = ctx.resolve_id(on[0]).ok_or_else(bad)?;
    ids::parse_calendar(&resolved).ok_or_else(bad)
}

/// A writable calendar of the owner, or the SetError.
async fn writable(
    ctx: &Ctx<'_>,
    owner: &Account,
    calendar: i64,
) -> Result<Result<CalendarView, Value>, MethodError> {
    match ctx
        .calendars()
        .calendar(&ctx.actor(), owner.id, calendar)
        .await
    {
        Ok(view) if view.access == Access::Read => Ok(Err(set_error(
            "forbidden",
            "the calendar is read-only",
            &[],
        ))),
        Ok(view) => Ok(Ok(view)),
        Err(CalendarError::NotFound) => Ok(Err(set_error(
            "invalidProperties",
            "no such calendar",
            &["calendarIds"],
        ))),
        Err(error) => Err(error.into()),
    }
}

fn valid_uid(uid: &str) -> bool {
    !uid.is_empty() && uid.len() <= 512 && !uid.chars().any(char::is_control)
}

/// What an attendee may patch (section 5.6), after instance patches were
/// turned into override paths.
fn attendee_may(path: &str, me: &[String]) -> bool {
    let path = match path.strip_prefix("recurrenceOverrides/") {
        Some(rest) => match rest.split_once('/') {
            Some((_, inner)) => inner,
            None => return false,
        },
        None => path,
    };
    let top = path.split('/').next().unwrap_or(path);
    match top {
        "alerts" | "freeBusyStatus" | "calendarIds" => true,
        "participants" => {
            let parts: Vec<&str> = path.split('/').collect();
            parts.len() == 3
                && me.iter().any(|id| id == parts[1])
                && (parts[2] == "participationStatus" || parts[2] == "expectReply")
        }
        _ => false,
    }
}

/// The patch keys an instance update may use (section 5.6).
fn instance_key_allowed(key: &str) -> bool {
    let top = key.split('/').next().unwrap_or(key);
    [
        "start",
        "duration",
        "title",
        "description",
        "locations",
        "status",
        "freeBusyStatus",
        "participants",
        "alerts",
    ]
    .contains(&top)
}

struct SetCtx<'a> {
    owner: &'a Account,
    mine: Vec<String>,
    send: bool,
    now: i64,
}

impl SetCtx<'_> {
    fn view(&self, ctx: &Ctx<'_>) -> View<'_> {
        View {
            mine: &self.mine,
            sharee: self.owner.id != ctx.account.id,
        }
    }

    fn options(&self, precondition: Precondition) -> PutOptions {
        PutOptions {
            precondition,
            schedule: self.send,
            schedule_reply: true,
        }
    }
}

async fn create_one(
    ctx: &Ctx<'_>,
    set: &SetCtx<'_>,
    object: &Value,
) -> Result<Result<Value, Value>, MethodError> {
    let Value::Object(event) = object else {
        return Ok(Err(set_error(
            "invalidArguments",
            "expected an object",
            &[],
        )));
    };
    let calendar = match event.get("calendarIds").map(|v| one_calendar(ctx, v)) {
        Some(Ok(calendar)) => calendar,
        Some(Err(error)) => return Ok(Err(error)),
        None => {
            return Ok(Err(set_error(
                "invalidProperties",
                "calendarIds is required",
                &["calendarIds"],
            )));
        }
    };
    if let Err(error) = writable(ctx, set.owner, calendar).await? {
        return Ok(Err(error));
    }
    let mut given = event.clone();
    given.remove("calendarIds");
    let uid = match given.remove("uid") {
        Some(Value::String(uid)) if valid_uid(&uid) => uid,
        None | Some(Value::Null) => uuid::Uuid::new_v4().hyphenated().to_string(),
        Some(_) => {
            return Ok(Err(set_error(
                "invalidProperties",
                "uid must be 1 to 512 octets",
                &["uid"],
            )));
        }
    };
    for (key, value) in [
        ("@type", json!("Event")),
        ("isDraft", json!(false)),
        ("useDefaultAlerts", json!(false)),
    ] {
        match given.remove(key) {
            None => {}
            Some(given) if given == value => {}
            Some(_) => {
                return Ok(Err(set_error(
                    "invalidProperties",
                    format!("{key} must be {value}"),
                    &[key],
                )));
            }
        }
    }
    if let Err(error) = js::check_writable(&Map::new(), &given) {
        return Ok(Err(error));
    }
    let object = match js::new_object(&given, &uid, &set.mine, set.now) {
        Ok(object) => object,
        Err(error) => return Ok(Err(error)),
    };
    let name = format!(
        "{}.ics",
        uid.chars()
            .map(|c| if c.is_ascii_alphanumeric() || "-_.@".contains(c) {
                c
            } else {
                '_'
            })
            .collect::<String>()
    );
    let calendars = ctx.calendars();
    let actor = ctx.actor();
    let put = calendars
        .put(
            &actor,
            set.owner.id,
            calendar,
            &name,
            object,
            set.options(Precondition::IfNoneMatch),
        )
        .await;
    let result = match put {
        Ok(result) => result,
        Err(CalendarError::Refused(rp_calendar::Refusal::UidConflict { .. }))
        | Err(CalendarError::Refused(rp_calendar::Refusal::UidInOtherCalendar { .. }))
        | Err(CalendarError::PreconditionFailed) => {
            let existing = calendars.object_by_uid(&actor, set.owner.id, &uid).await?;
            let mut error = set_error("alreadyExists", "an event with this uid exists", &["uid"]);
            error["existingId"] = json!(existing.map(|o| ids::event(o.meta.id)));
            return Ok(Err(error));
        }
        Err(error) => return Ok(Err(set_failure(error, "start")?)),
    };
    let stored = calendars
        .object(&actor, set.owner.id, result.meta.id)
        .await?;
    let view = set.view(ctx);
    let json = base_json(&stored, &view).unwrap_or_default();
    let mut answer = Map::new();
    for key in [
        "id",
        "uid",
        "@type",
        "isOrigin",
        "isDraft",
        "useDefaultAlerts",
        "sequence",
        "created",
        "updated",
        "participants",
        "alerts",
    ] {
        if let Some(value) = json.get(key) {
            answer.insert(key.into(), value.clone());
        }
    }
    if json.get("participants").is_some_and(|p| !p.is_null()) {
        answer.insert(
            "organizerCalendarAddress".into(),
            json.get("organizerCalendarAddress")
                .cloned()
                .unwrap_or(Value::Null),
        );
    }
    Ok(Ok(Value::Object(answer)))
}

/// Turns an instance patch into a patch of the base event's override for
/// that instance, materializing the override first so paths resolve.
fn instance_patch(
    base: &mut Map<String, Value>,
    stored: &StoredObject,
    local: DateTime,
    patch: &Map<String, Value>,
    view: &View<'_>,
) -> Result<Map<String, Value>, Value> {
    let key = js::local_iso(local);
    for name in patch.keys() {
        if !instance_key_allowed(name) {
            return Err(set_error(
                "invalidProperties",
                format!("{name} cannot be changed on one instance"),
                &[name.as_str()],
            ));
        }
    }
    let instance = js::instance_json(&stored.ical, local, view)
        .ok_or_else(|| set_error("notFound", "no such instance", &[]))?;
    let overrides = base
        .entry("recurrenceOverrides")
        .or_insert_with(|| Value::Object(Map::new()));
    if overrides.is_null() {
        *overrides = Value::Object(Map::new());
    }
    let overrides = overrides
        .as_object_mut()
        .ok_or_else(|| set_error("invalidPatch", "bad overrides", &[]))?;
    if overrides.get(&key).and_then(|v| v.get("excluded")) == Some(&json!(true)) {
        return Err(set_error("notFound", "the instance is excluded", &[]));
    }
    let full: Map<String, Value> = instance
        .into_iter()
        .filter(|(k, _)| js::OVERRIDABLE.contains(&k.as_str()))
        .collect();
    let mut entry = full;
    if let Some(Value::Object(existing)) = overrides.get(&key) {
        entry.extend(existing.clone());
    }
    overrides.insert(key.clone(), Value::Object(entry));
    Ok(patch
        .iter()
        .map(|(k, v)| (format!("recurrenceOverrides/{key}/{k}"), v.clone()))
        .collect())
}

/// Takes `calendarIds` out of a patch: the target calendar, if it moves.
fn take_calendar(
    ctx: &Ctx<'_>,
    patch: &mut Map<String, Value>,
    current: i64,
) -> Result<Option<i64>, Value> {
    let mut set: Map<String, Value> = Map::new();
    set.insert(ids::calendar(current), json!(true));
    let mut touched = false;
    let keys: Vec<String> = patch.keys().cloned().collect();
    for key in keys {
        if key == "calendarIds" {
            touched = true;
            set = match patch.remove(&key) {
                Some(Value::Object(map)) => map,
                _ => {
                    return Err(set_error(
                        "invalidProperties",
                        "calendarIds must be an object",
                        &["calendarIds"],
                    ));
                }
            };
        } else if let Some(id) = key.strip_prefix("calendarIds/") {
            touched = true;
            match patch.remove(&key) {
                Some(Value::Null) => {
                    set.remove(id);
                }
                Some(value) => {
                    set.insert(id.to_owned(), value);
                }
                None => {}
            }
        }
    }
    if !touched {
        return Ok(None);
    }
    let target = one_calendar(ctx, &Value::Object(set))?;
    Ok((target != current).then_some(target))
}

async fn update_one(
    ctx: &Ctx<'_>,
    set: &SetCtx<'_>,
    id: &str,
    patch: &Value,
    touched: &mut Vec<i64>,
) -> Result<Result<Value, Value>, MethodError> {
    let Value::Object(patch) = patch else {
        return Ok(Err(set_error("invalidPatch", "a patch is an object", &[])));
    };
    let not_found = || set_error("notFound", "no such event", &[]);
    let Some((number, instance)) = ids::parse_event(id) else {
        return Ok(Err(not_found()));
    };
    if touched.contains(&number) {
        return Ok(Err(set_error(
            "invalidArguments",
            "an event and its instances are updated in separate requests",
            &[],
        )));
    }
    let calendars = ctx.calendars();
    let actor = ctx.actor();
    let stored = match calendars.object(&actor, set.owner.id, number).await {
        Ok(stored) => stored,
        Err(CalendarError::NotFound) => return Ok(Err(not_found())),
        Err(error) => return Err(error.into()),
    };
    touched.push(number);
    let view = set.view(ctx);
    let mut patch = patch.clone();
    let target = match take_calendar(ctx, &mut patch, stored.meta.calendar) {
        Ok(target) => target,
        Err(error) => return Ok(Err(error)),
    };
    if instance.is_some() && target.is_some() {
        return Ok(Err(set_error(
            "invalidProperties",
            "an instance stays in its event's calendar",
            &["calendarIds"],
        )));
    }
    if let Some(target) = target
        && let Err(error) = writable(ctx, set.owner, target).await?
    {
        return Ok(Err(error));
    }

    let mut object = stored.ical.clone();
    let master_present = object.master().is_some();
    // The component the patch edits and its projection before.
    let (old, patch) = match (instance, master_present) {
        (None, true) => (base_json(&stored, &view).unwrap_or_default(), patch),
        (None, false) => return Ok(Err(not_found())),
        (Some(local), true) => {
            let mut base = base_json(&stored, &view).unwrap_or_default();
            match instance_patch(&mut base, &stored, local, &patch, &view) {
                // The materialized override is the "before" too, so only
                // what the patch says changes.
                Ok(patch) => (base, patch),
                Err(error) => return Ok(Err(error)),
            }
        }
        (Some(local), false) => match instance_full(&stored, local, &view) {
            Some(json) => (json, patch),
            None => return Ok(Err(not_found())),
        },
    };
    let is_origin = old.get("isOrigin") == Some(&json!(true));
    if !is_origin {
        let me: Vec<String> = set.mine.iter().map(|a| ids::participant(a)).collect();
        if let Some(key) = patch.keys().find(|key| !attendee_may(key, &me)) {
            let _ = key;
            return Ok(Err(set_error(
                "forbidden",
                "Only the organizer can change this event",
                &[],
            )));
        }
    }
    let mut new = old.clone();
    if let Err(error) = js::apply_patch_object(&mut new, &patch) {
        return Ok(Err(error));
    }
    if let Err(error) = js::check_writable(&old, &new) {
        return Ok(Err(error));
    }
    let written = match (instance, master_present) {
        (Some(local), false) => {
            let at = object.root.children.iter().position(|c| {
                c.name == "VEVENT" && ic::recurrence_local(&stored.ical, c) == Some(local)
            });
            match at {
                Some(at) => js::write_component(
                    &mut object.root.children[at],
                    &old,
                    &new,
                    &set.mine,
                    is_origin,
                ),
                None => Err(not_found()),
            }
        }
        _ => {
            let at = object
                .root
                .children
                .iter()
                .position(|c| c.name == "VEVENT" && ic::prop(c, "RECURRENCE-ID").is_none());
            let at = at.unwrap_or(0);
            js::write_component(
                &mut object.root.children[at],
                &old,
                &new,
                &set.mine,
                is_origin,
            )
            .and_then(|()| js::write_overrides(&mut object, &old, &new, &view))
            .and_then(|()| js::propagate(&mut object, &old, &new, &view))
            .map(|()| drop_overrides_after_until(&mut object, &old, &new))
        }
    };
    if let Err(error) = written {
        return Ok(Err(error));
    }
    let mut meta = stored.meta.clone();
    if object != stored.ical {
        js::ensure_timezones(&mut object);
        js::touch(&mut object, set.now);
        let put = calendars
            .put(
                &actor,
                set.owner.id,
                stored.meta.calendar,
                &stored.meta.resource_name,
                object,
                set.options(Precondition::IfMatch(stored.meta.etag())),
            )
            .await;
        match put {
            Ok(result) => meta = result.meta,
            Err(error) => return Ok(Err(set_failure(error, "start")?)),
        }
    }
    if let Some(target) = target {
        let moved = calendars
            .move_object(
                &actor,
                set.owner.id,
                meta.calendar,
                &meta.resource_name,
                target,
                &meta.resource_name,
                Precondition::None,
            )
            .await;
        if let Err(error) = moved {
            return Ok(Err(set_failure(error, "calendarIds")?));
        }
    }
    let stored = calendars.object(&actor, set.owner.id, number).await?;
    let after = match instance {
        Some(local) => instance_full(&stored, local, &view),
        None => base_json(&stored, &view),
    }
    .unwrap_or_default();
    let mut answer = Map::new();
    for key in ["updated", "sequence"] {
        if after.get(key) != old.get(key) {
            answer.insert(key.into(), after.get(key).cloned().unwrap_or(Value::Null));
        }
    }
    let maps_touched = patch
        .keys()
        .any(|k| k.contains("participants") || k.contains("alerts"));
    if maps_touched {
        for key in ["participants", "alerts"] {
            answer.insert(key.into(), after.get(key).cloned().unwrap_or(Value::Null));
        }
    }
    Ok(Ok(null_if_empty(answer)))
}

/// "This and following": overrides of the old series dated at or after
/// its new end go when `until` moves before them (section 5.6).
fn drop_overrides_after_until(
    object: &mut rp_ical::IcalObject,
    old: &Map<String, Value>,
    new: &Map<String, Value>,
) {
    let until_of = |m: &Map<String, Value>| {
        m.get("recurrenceRule")
            .and_then(|r| r.get("until"))
            .and_then(Value::as_str)
            .and_then(js::parse_local)
    };
    let Some(until) = until_of(new) else {
        return;
    };
    if until_of(old) == Some(until) {
        return;
    }
    let snapshot = object.clone();
    object.root.children.retain(|c| {
        c.name != "VEVENT" || ic::recurrence_local(&snapshot, c).is_none_or(|local| local <= until)
    });
}

async fn destroy_one(
    ctx: &Ctx<'_>,
    set: &SetCtx<'_>,
    id: &str,
) -> Result<Result<(), Value>, MethodError> {
    let not_found = || set_error("notFound", "no such event", &[]);
    let Some((number, instance)) = ids::parse_event(id) else {
        return Ok(Err(not_found()));
    };
    let calendars = ctx.calendars();
    let actor = ctx.actor();
    let stored = match calendars.object(&actor, set.owner.id, number).await {
        Ok(stored) => stored,
        Err(CalendarError::NotFound) => return Ok(Err(not_found())),
        Err(error) => return Err(error.into()),
    };
    let delete = |stored: &StoredObject| {
        let meta = stored.meta.clone();
        async move {
            calendars
                .delete(
                    &actor,
                    set.owner.id,
                    meta.calendar,
                    &meta.resource_name,
                    set.options(Precondition::IfMatch(meta.etag())),
                )
                .await
        }
    };
    let Some(local) = instance else {
        if stored.ical.master().is_none() {
            return Ok(Err(not_found()));
        }
        return Ok(match delete(&stored).await {
            Ok(()) => Ok(()),
            Err(error) => Err(set_failure(error, "id")?),
        });
    };
    let view = set.view(ctx);
    if instance_full(&stored, local, &view).is_none() {
        return Ok(Err(not_found()));
    }
    let mut object = stored.ical.clone();
    let result = if object.master().is_some() {
        let old = base_json(&stored, &view).unwrap_or_default();
        let mut new = old.clone();
        let patch: Map<String, Value> = [(
            format!("recurrenceOverrides/{}", js::local_iso(local)),
            json!({ "excluded": true }),
        )]
        .into_iter()
        .collect();
        if !matches!(new.get("recurrenceOverrides"), Some(Value::Object(_))) {
            new.insert("recurrenceOverrides".into(), json!({}));
        }
        if let Err(error) = js::apply_patch_object(&mut new, &patch) {
            return Ok(Err(error));
        }
        if let Err(error) = js::write_overrides(&mut object, &old, &new, &view) {
            return Ok(Err(error));
        }
        let left = rp_ical::recur::expand(&object, i64::MIN / 4, i64::MAX / 4, &TimeZone::UTC, 1);
        if left.instances.is_empty() {
            delete(&stored).await
        } else {
            js::touch(&mut object, set.now);
            calendars
                .put(
                    &actor,
                    set.owner.id,
                    stored.meta.calendar,
                    &stored.meta.resource_name,
                    object,
                    set.options(Precondition::IfMatch(stored.meta.etag())),
                )
                .await
                .map(|_| ())
        }
    } else {
        let snapshot = object.clone();
        object
            .root
            .children
            .retain(|c| c.name != "VEVENT" || ic::recurrence_local(&snapshot, c) != Some(local));
        if ic::events(&object).next().is_none() {
            delete(&stored).await
        } else {
            calendars
                .put(
                    &actor,
                    set.owner.id,
                    stored.meta.calendar,
                    &stored.meta.resource_name,
                    object,
                    set.options(Precondition::IfMatch(stored.meta.etag())),
                )
                .await
                .map(|_| ())
        }
    };
    Ok(match result {
        Ok(()) => Ok(()),
        Err(error) => Err(set_failure(error, "id")?),
    })
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let owner = ctx.calendar_account(args)?;
    let old_state = state(ctx, owner, crate::calendar::KIND_EVENT).await?;
    check_if_in_state(args, &old_state)?;
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    if create.len() + update.len() + destroy.len() > crate::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            "too many objects in one CalendarEvent/set",
        ));
    }
    let set = SetCtx {
        owner,
        mine: mine(ctx).await?,
        send: opt_bool(args, "sendSchedulingMessages")?,
        now: crate::request::unix_now(),
    };

    let mut created = Map::new();
    let mut not_created = Map::new();
    for (key, object) in create {
        match create_one(ctx, &set, &object).await? {
            Ok(answer) => {
                if let Some(id) = answer.get("id").and_then(Value::as_str) {
                    ctx.record_created(&key, id);
                }
                created.insert(key, answer);
            }
            Err(error) => {
                not_created.insert(key, error);
            }
        }
    }
    let mut updated = Map::new();
    let mut not_updated = Map::new();
    let mut touched = Vec::new();
    for (id, patch) in update {
        let resolved = ctx.resolve_id(&id).unwrap_or_default();
        match update_one(ctx, &set, &resolved, &patch, &mut touched).await? {
            Ok(answer) => {
                updated.insert(id, answer);
            }
            Err(error) => {
                not_updated.insert(id, error);
            }
        }
    }
    let mut destroyed = Vec::new();
    let mut not_destroyed = Map::new();
    for id in destroy {
        let resolved = ctx.resolve_id(&id).unwrap_or_default();
        match destroy_one(ctx, &set, &resolved).await? {
            Ok(()) => destroyed.push(json!(id)),
            Err(error) => {
                not_destroyed.insert(id, error);
            }
        }
    }
    Ok(json!({
        "accountId": owner.id.to_string(),
        "oldState": old_state,
        "newState": state(ctx, owner, crate::calendar::KIND_EVENT).await?,
        "created": null_if_empty(created),
        "updated": null_if_empty(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { Value::Array(destroyed) },
        "notCreated": null_if_empty(not_created),
        "notUpdated": null_if_empty(not_updated),
        "notDestroyed": null_if_empty(not_destroyed),
    }))
}
