//! JSCalendar 2.0 events as projections of stored iCalendar
//! (docs/calendar.md section 5.4).
//!
//! Reading turns one VEVENT into an `Event` object. Writing compares the
//! object before and after a change and rewrites only the iCalendar
//! properties behind the JSON properties that changed, so whatever a CalDAV
//! client stored and the projection does not show survives webmail edits.

use rp_ical::jiff;

use crate::ids;
use crate::request::set_error;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use rp_calendar::sched::ical::{self as ic, line, set_param};
use rp_ical::value::{self, DateOrDateTime, Duration};
use rp_ical::{Component, IcalObject, Line};
use serde_json::{Map, Value, json};

pub(crate) type SetErr = Value;

fn invalid(description: impl Into<String>, property: &str) -> SetErr {
    set_error("invalidProperties", description, &[property])
}

// --- Value formats -------------------------------------------------------

/// `YYYY-MM-DDTHH:MM:SS`, a JSCalendar LocalDateTime.
pub(crate) fn local_iso(local: DateTime) -> String {
    local.strftime("%Y-%m-%dT%H:%M:%S").to_string()
}

pub(crate) fn parse_local(text: &str) -> Option<DateTime> {
    let b = text.as_bytes();
    let shaped = b.len() == 19
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b.iter()
            .enumerate()
            .all(|(i, c)| [4, 7, 10, 13, 16].contains(&i) || c.is_ascii_digit());
    if !shaped {
        return None;
    }
    let n = |r: std::ops::Range<usize>| text[r].parse::<i32>().ok();
    let date = jiff::civil::Date::new(n(0..4)? as i16, n(5..7)? as i8, n(8..10)? as i8).ok()?;
    let time =
        jiff::civil::Time::new(n(11..13)? as i8, n(14..16)? as i8, n(17..19)? as i8, 0).ok()?;
    Some(date.to_datetime(time))
}

/// `YYYY-MM-DDTHH:MM:SSZ`, a UTCDateTime.
pub(crate) fn utc_iso(seconds: i64) -> String {
    let local = TimeZone::UTC
        .to_datetime(jiff::Timestamp::from_second(seconds).unwrap_or(jiff::Timestamp::UNIX_EPOCH));
    format!("{}Z", local_iso(local))
}

pub(crate) fn parse_utc(text: &str) -> Option<i64> {
    let local = parse_local(text.strip_suffix('Z')?)?;
    Some(TimeZone::UTC.to_timestamp(local).ok()?.as_second())
}

fn duration_text(days: i64, seconds: i64) -> String {
    Duration {
        negative: false,
        days,
        seconds,
    }
    .to_value()
}

/// A JSCalendar Duration (no sign, no weeks in what we write).
fn parse_duration(text: &str) -> Option<Duration> {
    let duration = Duration::parse(text)?;
    (!duration.negative && !text.starts_with('+')).then_some(duration)
}

// --- Time ------------------------------------------------------------------

/// The zone a JSCalendar event's times are in.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Zone {
    Floating,
    Utc,
    Named(String),
}

impl Zone {
    pub fn json(&self) -> Value {
        match self {
            Zone::Floating => Value::Null,
            Zone::Utc => json!("Etc/UTC"),
            Zone::Named(name) => json!(name),
        }
    }

    pub fn resolve(&self, floating: &TimeZone) -> TimeZone {
        match self {
            Zone::Floating => floating.clone(),
            Zone::Utc => TimeZone::UTC,
            Zone::Named(name) => TimeZone::get(name).unwrap_or(TimeZone::UTC),
        }
    }
}

/// When a component happens, as JSCalendar sees it.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Time {
    pub start: DateTime,
    pub zone: Zone,
    pub all_day: bool,
    pub days: i64,
    pub seconds: i64,
}

impl Time {
    /// The instants of the start and the end.
    pub fn instants(&self, floating: &TimeZone) -> Option<(i64, i64)> {
        let zone = self.zone.resolve(floating);
        let start = zone.to_ambiguous_timestamp(self.start).compatible().ok()?;
        let end_local = self
            .start
            .checked_add(jiff::Span::new().days(self.days))
            .ok()?;
        let end = zone.to_ambiguous_timestamp(end_local).compatible().ok()?;
        Some((start.as_second(), end.as_second() + self.seconds))
    }
}

pub(crate) fn read_time(object: &IcalObject, component: &Component) -> Option<Time> {
    let start_line = ic::prop(component, "DTSTART")?;
    let start = ic::date_value(start_line)?;
    let (local, zone) = match (&start, start_line.param("TZID")) {
        (DateOrDateTime::Date(_), _) => (start.local(), Zone::Floating),
        (
            DateOrDateTime::DateTime {
                utc: true,
                local,
                tzid: None,
            },
            _,
        ) => (*local, Zone::Utc),
        (DateOrDateTime::DateTime { local, .. }, Some(tzid)) => {
            let resolved = rp_ical::tz::resolve(tzid, object);
            match resolved.iana {
                Some(iana) if iana == "UTC" || iana == "Etc/UTC" => (*local, Zone::Utc),
                Some(iana) => (*local, Zone::Named(iana)),
                None => {
                    // A zone we only know as a fixed offset: show it in UTC.
                    let instant = resolved
                        .zone
                        .to_ambiguous_timestamp(*local)
                        .compatible()
                        .ok()?;
                    (TimeZone::UTC.to_datetime(instant), Zone::Utc)
                }
            }
        }
        (DateOrDateTime::DateTime { local, .. }, None) => (*local, Zone::Floating),
    };
    let all_day = start.is_date();
    let zone_tz = zone.resolve(&TimeZone::UTC);
    let (days, seconds) = match (
        ic::prop(component, "DTEND"),
        ic::prop(component, "DURATION"),
    ) {
        (Some(end), _) => {
            let end_local = if all_day {
                ic::date_value(end)?.local()
            } else {
                ic::local_in(object, end, &zone_tz)?
            };
            let total = end_local.duration_since(local).as_secs().max(0);
            if all_day {
                (total / 86_400, 0)
            } else {
                (total / 86_400, total % 86_400)
            }
        }
        (None, Some(duration)) => {
            let d = Duration::parse(duration.value.trim())?;
            if d.negative {
                (0, 0)
            } else {
                (d.days, d.seconds)
            }
        }
        (None, None) if all_day => (1, 0),
        (None, None) => (0, 0),
    };
    Some(Time {
        start: local,
        zone,
        all_day,
        days,
        seconds,
    })
}

fn time_json(time: &Time) -> [(&'static str, Value); 4] {
    [
        ("start", json!(local_iso(time.start))),
        ("timeZone", time.zone.json()),
        ("showWithoutTime", json!(time.all_day)),
        ("duration", json!(duration_text(time.days, time.seconds))),
    ]
}

// --- Participants and alerts ----------------------------------------------

fn role_json(line: &Line) -> &'static str {
    match ic::param(line, "ROLE")
        .map(str::to_ascii_uppercase)
        .as_deref()
    {
        Some("CHAIR") => "chair",
        Some("OPT-PARTICIPANT") => "optional",
        Some("NON-PARTICIPANT") => "informational",
        _ => "required",
    }
}

fn role_ical(role: &str) -> Option<&'static str> {
    Some(match role {
        "chair" => "CHAIR",
        "required" => "REQ-PARTICIPANT",
        "optional" => "OPT-PARTICIPANT",
        "informational" => "NON-PARTICIPANT",
        _ => return None,
    })
}

const PARTSTATS: &[&str] = &[
    "needs-action",
    "accepted",
    "declined",
    "tentative",
    "delegated",
];

fn participant_json(line: Option<&Line>, address: &str, name: Option<&str>, owner: bool) -> Value {
    let mut object = Map::new();
    object.insert("@type".into(), json!("Participant"));
    if let Some(name) = line.and_then(|l| ic::param(l, "CN")).or(name) {
        object.insert("name".into(), json!(name));
    }
    object.insert("email".into(), json!(address));
    object.insert("calendarAddress".into(), json!(value::mailto(address)));
    object.insert("kind".into(), json!("individual"));
    match line {
        Some(line) => {
            object.insert("role".into(), json!(role_json(line)));
            object.insert(
                "participationStatus".into(),
                json!(ic::partstat(line).to_ascii_lowercase()),
            );
            let rsvp = ic::param(line, "RSVP").is_some_and(|v| v.eq_ignore_ascii_case("TRUE"));
            object.insert("expectReply".into(), json!(rsvp));
        }
        None => {
            object.insert("role".into(), json!("chair"));
            object.insert("participationStatus".into(), json!("accepted"));
            object.insert("expectReply".into(), json!(false));
        }
    }
    if owner {
        object.insert("isOwner".into(), json!(true));
    }
    Value::Object(object)
}

fn participants_json(component: &Component) -> Value {
    let mut out = Map::new();
    let organizer = ic::prop(component, "ORGANIZER");
    let organizer_address = organizer.and_then(ic::address);
    if let (Some(line), Some(address)) = (organizer, &organizer_address) {
        let attendee = ic::attendee(component, address);
        let name = ic::param(line, "CN");
        out.insert(
            ids::participant(address),
            participant_json(attendee, address, name, true),
        );
    }
    for line in ic::props(component, "ATTENDEE") {
        let Some(address) = ic::address(line) else {
            continue;
        };
        if Some(&address) == organizer_address.as_ref() {
            continue;
        }
        out.insert(
            ids::participant(&address),
            participant_json(Some(line), &address, None, false),
        );
    }
    if out.is_empty() {
        Value::Null
    } else {
        Value::Object(out)
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// The id of each VALARM: its UID when it can be one, else its position.
fn alert_ids(component: &Component) -> Vec<(String, &Component)> {
    component
        .children
        .iter()
        .filter(|child| child.name == "VALARM")
        .enumerate()
        .map(|(i, alarm)| {
            let id = ic::prop_value(alarm, "UID")
                .filter(|uid| valid_id(uid))
                .map(str::to_owned)
                .unwrap_or_else(|| (i + 1).to_string());
            (id, alarm)
        })
        .collect()
}

fn alert_json(alarm: &Component) -> Option<Value> {
    let trigger = ic::prop(alarm, "TRIGGER")?;
    let mut object = Map::new();
    object.insert("@type".into(), json!("Alert"));
    let absolute = ic::param(trigger, "VALUE").is_some_and(|v| v.eq_ignore_ascii_case("DATE-TIME"));
    if absolute {
        let when = ic::utc_seconds(&trigger.value)?;
        object.insert(
            "trigger".into(),
            json!({ "@type": "AbsoluteTrigger", "when": utc_iso(when) }),
        );
    } else {
        let duration = Duration::parse(trigger.value.trim())?;
        let relative = match ic::param(trigger, "RELATED")
            .map(str::to_ascii_uppercase)
            .as_deref()
        {
            Some("END") => "end",
            _ => "start",
        };
        object.insert(
            "trigger".into(),
            json!({ "@type": "OffsetTrigger", "offset": duration.to_value(), "relativeTo": relative }),
        );
    }
    object.insert("action".into(), json!("display"));
    if let Some(ack) = ic::prop_value(alarm, "ACKNOWLEDGED").and_then(ic::utc_seconds) {
        object.insert("acknowledged".into(), json!(utc_iso(ack)));
    }
    Some(Value::Object(object))
}

fn alerts_json(component: &Component) -> Value {
    let out: Map<String, Value> = alert_ids(component)
        .into_iter()
        .filter_map(|(id, alarm)| Some((id, alert_json(alarm)?)))
        .collect();
    if out.is_empty() {
        Value::Null
    } else {
        Value::Object(out)
    }
}

// --- Recurrence -------------------------------------------------------------

const RULE_PARTS: &[(&str, &str)] = &[
    ("BYMONTHDAY", "byMonthDay"),
    ("BYYEARDAY", "byYearDay"),
    ("BYWEEKNO", "byWeekNo"),
    ("BYHOUR", "byHour"),
    ("BYMINUTE", "byMinute"),
    ("BYSECOND", "bySecond"),
    ("BYSETPOS", "bySetPosition"),
];

fn rule_json(rule: &str, object: &IcalObject, time: &Time) -> Value {
    let mut out = Map::new();
    out.insert("@type".into(), json!("RecurrenceRule"));
    for part in rule.split(';') {
        let Some((key, val)) = part.split_once('=') else {
            continue;
        };
        let (key, val) = (key.trim().to_ascii_uppercase(), val.trim());
        match key.as_str() {
            "FREQ" => {
                out.insert("frequency".into(), json!(val.to_ascii_lowercase()));
            }
            "INTERVAL" => {
                if let Ok(n) = val.parse::<u64>() {
                    out.insert("interval".into(), json!(n));
                }
            }
            "COUNT" => {
                if let Ok(n) = val.parse::<u64>() {
                    out.insert("count".into(), json!(n));
                }
            }
            "WKST" => {
                out.insert("firstDayOfWeek".into(), json!(val.to_ascii_lowercase()));
            }
            "RSCALE" => {
                out.insert("rscale".into(), json!(val.to_ascii_lowercase()));
            }
            "SKIP" => {
                out.insert("skip".into(), json!(val.to_ascii_lowercase()));
            }
            "BYDAY" => {
                let days: Vec<Value> = val
                    .split(',')
                    .filter(|d| d.len() >= 2)
                    .map(|d| {
                        let (nth, day) = d.split_at(d.len() - 2);
                        let mut entry = json!({ "@type": "NDay", "day": day.to_ascii_lowercase() });
                        if let Ok(n) = nth.parse::<i64>() {
                            entry["nthOfPeriod"] = json!(n);
                        }
                        entry
                    })
                    .collect();
                out.insert("byDay".into(), json!(days));
            }
            "BYMONTH" => {
                let months: Vec<Value> = val
                    .split(',')
                    .map(|m| json!(m.to_ascii_uppercase()))
                    .collect();
                out.insert("byMonth".into(), json!(months));
            }
            "UNTIL" => {
                if let Some(until) = ic::parse_value(val) {
                    let local = match until {
                        DateOrDateTime::Date(date) if !time.all_day => date.at(23, 59, 59, 0),
                        DateOrDateTime::Date(date) => date.at(0, 0, 0, 0),
                        DateOrDateTime::DateTime {
                            local,
                            utc: true,
                            tzid: None,
                        } => {
                            let zone = time.zone.resolve(&TimeZone::UTC);
                            TimeZone::UTC
                                .to_ambiguous_timestamp(local)
                                .compatible()
                                .map(|ts| zone.to_datetime(ts))
                                .unwrap_or(local)
                        }
                        DateOrDateTime::DateTime { local, .. } => local,
                    };
                    out.insert("until".into(), json!(local_iso(local)));
                }
            }
            other => {
                if let Some((_, name)) = RULE_PARTS.iter().find(|(k, _)| *k == other) {
                    let numbers: Vec<Value> = val
                        .split(',')
                        .filter_map(|n| n.parse::<i64>().ok())
                        .map(|n| json!(n))
                        .collect();
                    out.insert((*name).into(), json!(numbers));
                }
            }
        }
    }
    let _ = object;
    Value::Object(out)
}

fn rule_ical(rule: &Value, time: &Time) -> Result<String, SetErr> {
    let bad = |why: &str| invalid(format!("recurrenceRule: {why}"), "recurrenceRule");
    let Value::Object(rule) = rule else {
        return Err(bad("must be an object"));
    };
    let mut parts = Vec::new();
    let frequency = rule
        .get("frequency")
        .and_then(Value::as_str)
        .filter(|f| {
            [
                "yearly", "monthly", "weekly", "daily", "hourly", "minutely", "secondly",
            ]
            .contains(f)
        })
        .ok_or_else(|| bad("frequency is required"))?;
    parts.push(format!("FREQ={}", frequency.to_ascii_uppercase()));
    for (key, val) in rule {
        match key.as_str() {
            "@type" | "frequency" => {}
            "rscale" => {
                if val.as_str() != Some("gregorian") {
                    return Err(bad("only the gregorian rscale is supported"));
                }
            }
            "skip" => {
                if val.as_str() != Some("omit") {
                    return Err(bad("skip is not supported"));
                }
            }
            "interval" => {
                let n = val
                    .as_u64()
                    .filter(|n| *n >= 1)
                    .ok_or_else(|| bad("interval"))?;
                if n != 1 {
                    parts.push(format!("INTERVAL={n}"));
                }
            }
            "count" => {
                if !val.is_null() {
                    let n = val
                        .as_u64()
                        .filter(|n| *n >= 1)
                        .ok_or_else(|| bad("count"))?;
                    parts.push(format!("COUNT={n}"));
                }
            }
            "firstDayOfWeek" => {
                let day = val
                    .as_str()
                    .filter(|d| is_day(d))
                    .ok_or_else(|| bad("firstDayOfWeek"))?;
                parts.push(format!("WKST={}", day.to_ascii_uppercase()));
            }
            "byDay" => {
                let list = val.as_array().ok_or_else(|| bad("byDay"))?;
                let mut days = Vec::new();
                for entry in list {
                    let day = entry
                        .get("day")
                        .and_then(Value::as_str)
                        .filter(|d| is_day(d))
                        .ok_or_else(|| bad("byDay"))?;
                    let nth = match entry.get("nthOfPeriod") {
                        None | Some(Value::Null) => String::new(),
                        Some(n) => n
                            .as_i64()
                            .filter(|n| *n != 0)
                            .ok_or_else(|| bad("nthOfPeriod"))?
                            .to_string(),
                    };
                    days.push(format!("{nth}{}", day.to_ascii_uppercase()));
                }
                if !days.is_empty() {
                    parts.push(format!("BYDAY={}", days.join(",")));
                }
            }
            "byMonth" => {
                let list = val.as_array().ok_or_else(|| bad("byMonth"))?;
                let months: Option<Vec<String>> = list
                    .iter()
                    .map(|m| m.as_str().map(str::to_ascii_uppercase))
                    .collect();
                let months = months.ok_or_else(|| bad("byMonth"))?;
                if !months.is_empty() {
                    parts.push(format!("BYMONTH={}", months.join(",")));
                }
            }
            "until" => {
                if val.is_null() {
                    continue;
                }
                let local = val
                    .as_str()
                    .and_then(parse_local)
                    .ok_or_else(|| bad("until"))?;
                let text = if time.all_day {
                    DateOrDateTime::Date(local.date()).to_value()
                } else {
                    match &time.zone {
                        Zone::Floating => DateOrDateTime::DateTime {
                            local,
                            utc: false,
                            tzid: None,
                        }
                        .to_value(),
                        zone => {
                            let tz = zone.resolve(&TimeZone::UTC);
                            let instant = tz
                                .to_ambiguous_timestamp(local)
                                .compatible()
                                .map_err(|_| bad("until"))?;
                            let utc = TimeZone::UTC.to_datetime(instant);
                            DateOrDateTime::DateTime {
                                local: utc,
                                utc: true,
                                tzid: None,
                            }
                            .to_value()
                        }
                    }
                };
                parts.push(format!("UNTIL={text}"));
            }
            other => {
                let Some((part, _)) = RULE_PARTS.iter().find(|(_, name)| *name == other) else {
                    return Err(bad(&format!("unknown property {other}")));
                };
                let list = val.as_array().ok_or_else(|| bad(other))?;
                let numbers: Option<Vec<String>> = list
                    .iter()
                    .map(|n| n.as_i64().map(|n| n.to_string()))
                    .collect();
                let numbers = numbers.ok_or_else(|| bad(other))?;
                if !numbers.is_empty() {
                    parts.push(format!("{part}={}", numbers.join(",")));
                }
            }
        }
    }
    Ok(parts.join(";"))
}

fn is_day(day: &str) -> bool {
    ["mo", "tu", "we", "th", "fr", "sa", "su"].contains(&day)
}

/// The properties an override can change (section 5.6).
pub(crate) const OVERRIDABLE: &[&str] = &[
    "start",
    "duration",
    "showWithoutTime",
    "title",
    "description",
    "locations",
    "status",
    "freeBusyStatus",
    "participants",
    "alerts",
];

/// What the projection needs besides the object.
pub(crate) struct View<'a> {
    /// The viewer's addresses, for `isOrigin`.
    pub mine: &'a [String],
    /// A sharee: no alerts, and private events reduced to their time.
    pub sharee: bool,
}

fn is_private(component: &Component) -> bool {
    matches!(
        ic::prop_value(component, "CLASS")
            .map(str::to_ascii_uppercase)
            .as_deref(),
        Some("PRIVATE" | "CONFIDENTIAL")
    )
}

/// Properties of one VEVENT, as section 5.4 maps them (without ids and
/// recurrence, which depend on where the component sits).
pub(crate) fn component_json(
    object: &IcalObject,
    component: &Component,
    view: &View<'_>,
) -> Map<String, Value> {
    let mut out = Map::new();
    let time = read_time(object, component);
    if let Some(time) = &time {
        for (key, val) in time_json(time) {
            out.insert(key.into(), val);
        }
    }
    let status = ic::prop_value(component, "STATUS")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| ["confirmed", "tentative", "cancelled"].contains(&s.as_str()))
        .unwrap_or_else(|| "confirmed".into());
    out.insert("status".into(), json!(status));
    let transparent = ic::prop_value(component, "TRANSP")
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("TRANSPARENT"));
    out.insert(
        "freeBusyStatus".into(),
        json!(if transparent { "free" } else { "busy" }),
    );
    out.insert(
        "privacy".into(),
        json!(if is_private(component) {
            "private"
        } else {
            "public"
        }),
    );
    if view.sharee && is_private(component) {
        return out;
    }
    out.insert(
        "title".into(),
        json!(ic::text(component, "SUMMARY").unwrap_or_default()),
    );
    out.insert(
        "description".into(),
        json!(ic::text(component, "DESCRIPTION").unwrap_or_default()),
    );
    let location = ic::text(component, "LOCATION").filter(|l| !l.is_empty());
    out.insert(
        "locations".into(),
        match location {
            Some(name) => json!({ "1": { "@type": "Location", "name": name } }),
            None => Value::Null,
        },
    );
    out.insert("participants".into(), participants_json(component));
    out.insert(
        "alerts".into(),
        if view.sharee {
            Value::Null
        } else {
            alerts_json(component)
        },
    );
    out
}

/// The `Event` for an object's master, or for one component standing on
/// its own (an override without a master).
pub(crate) fn event_json(
    object: &IcalObject,
    component: &Component,
    view: &View<'_>,
    with_recurrence: bool,
) -> Map<String, Value> {
    let mut out = Map::new();
    out.insert("@type".into(), json!("Event"));
    out.insert("uid".into(), json!(object.uid().unwrap_or_default()));
    let organizer = ic::organizer(component);
    let is_origin = organizer.as_ref().is_none_or(|o| view.mine.contains(o));
    out.insert("isOrigin".into(), json!(is_origin));
    out.insert("isDraft".into(), json!(false));
    out.insert("useDefaultAlerts".into(), json!(false));
    out.insert("descriptionContentType".into(), json!("text/plain"));
    out.insert("sequence".into(), json!(ic::sequence(component)));
    for (key, name) in [("created", "CREATED"), ("updated", "LAST-MODIFIED")] {
        let when = ic::prop_value(component, name)
            .or_else(|| ic::prop_value(component, "DTSTAMP"))
            .and_then(ic::utc_seconds)
            .map(utc_iso);
        out.insert(key.into(), json!(when));
    }
    out.insert(
        "organizerCalendarAddress".into(),
        json!(organizer.map(|o| value::mailto(&o))),
    );
    out.extend(component_json(object, component, view));
    let private_for_sharee = view.sharee && is_private(component);
    let time = read_time(object, component);
    if with_recurrence {
        let rule = ic::prop_value(component, "RRULE");
        out.insert(
            "recurrenceRule".into(),
            match (rule, &time) {
                (Some(rule), Some(time)) => rule_json(rule, object, time),
                _ => Value::Null,
            },
        );
        out.insert(
            "recurrenceOverrides".into(),
            overrides_json(object, component, view, private_for_sharee),
        );
        out.insert("recurrenceId".into(), Value::Null);
        out.insert("recurrenceIdTimeZone".into(), Value::Null);
    }
    if let Some(related) = related_json(component) {
        out.insert("relatedTo".into(), related);
    }
    out
}

fn related_json(component: &Component) -> Option<Value> {
    let mut out = Map::new();
    for line in ic::props(component, "RELATED-TO") {
        let kind = ic::param(line, "RELTYPE")
            .unwrap_or("PARENT")
            .to_ascii_lowercase();
        if kind != "first" && kind != "next" {
            continue;
        }
        let entry = out
            .entry(line.value.clone())
            .or_insert_with(|| json!({ "@type": "Relation", "relation": {} }));
        entry["relation"][kind] = json!(true);
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

/// The master's instance at `local`, before any override.
fn instance_time(master: &Time, local: DateTime) -> Time {
    Time {
        start: local,
        ..master.clone()
    }
}

fn overrides_json(
    object: &IcalObject,
    master: &Component,
    view: &View<'_>,
    redacted: bool,
) -> Value {
    let mut out = Map::new();
    let zone = ic::master_zone(object, &TimeZone::UTC);
    for name in ["EXDATE", "RDATE"] {
        for line in ic::props(master, name) {
            for value in DateOrDateTime::list(line) {
                let local = if value.is_date() {
                    value.local()
                } else {
                    let mut single = line.clone();
                    single.value = value.to_value();
                    ic::local_in(object, &single, &zone).unwrap_or(value.local())
                };
                let entry = if name == "EXDATE" {
                    json!({ "excluded": true })
                } else {
                    json!({})
                };
                out.insert(local_iso(local), entry);
            }
        }
    }
    let base = component_json(object, master, view);
    for component in object.overrides() {
        let Some(local) = ic::recurrence_local(object, component) else {
            continue;
        };
        let own = component_json(object, component, view);
        let mut expected = base.clone();
        if let Some(time) = read_time(object, master) {
            for (k, v) in time_json(&instance_time(&time, local)) {
                expected.insert(k.into(), v);
            }
        }
        let mut patch = Map::new();
        for key in OVERRIDABLE {
            let (before, after) = (expected.get(*key), own.get(*key));
            if before != after {
                patch.insert((*key).into(), after.cloned().unwrap_or(Value::Null));
            }
        }
        if redacted {
            patch.retain(|key, _| ["start", "duration", "showWithoutTime"].contains(&key.as_str()));
        }
        out.insert(local_iso(local), Value::Object(patch));
    }
    if out.is_empty() {
        Value::Null
    } else {
        Value::Object(out)
    }
}

/// The JSON of one instance: the override's own component, or the master
/// moved to the instance.
pub(crate) fn instance_json(
    object: &IcalObject,
    local: DateTime,
    view: &View<'_>,
) -> Option<Map<String, Value>> {
    let own = object
        .overrides()
        .find(|o| ic::recurrence_local(object, o) == Some(local));
    let mut out = match (own, object.master()) {
        (Some(component), _) => event_json(object, component, view, false),
        (None, Some(master)) => {
            let mut out = event_json(object, master, view, false);
            if let Some(time) = read_time(object, master) {
                for (key, val) in time_json(&instance_time(&time, local)) {
                    out.insert(key.into(), val);
                }
            }
            out
        }
        (None, None) => return None,
    };
    let zone = object
        .master()
        .and_then(|m| read_time(object, m))
        .map(|t| t.zone.json())
        .unwrap_or(Value::Null);
    out.insert("recurrenceId".into(), json!(local_iso(local)));
    out.insert("recurrenceIdTimeZone".into(), zone);
    out.insert("recurrenceRule".into(), Value::Null);
    out.insert("recurrenceOverrides".into(), Value::Null);
    Some(out)
}

// --- Writing ------------------------------------------------------------------

/// Top-level properties a client may set (section 5.4, writable).
const WRITABLE: &[&str] = &[
    "title",
    "description",
    "start",
    "timeZone",
    "duration",
    "showWithoutTime",
    "status",
    "freeBusyStatus",
    "privacy",
    "locations",
    "recurrenceRule",
    "recurrenceOverrides",
    "participants",
    "alerts",
    "relatedTo",
];

/// Server-set properties: accepted when unchanged, refused otherwise.
const SERVER_SET: &[&str] = &[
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
    "descriptionContentType",
    "organizerCalendarAddress",
    "useDefaultAlerts",
    "recurrenceId",
    "recurrenceIdTimeZone",
    "utcStart",
    "utcEnd",
];

/// The time described by a JSON event, checked (sections 7.1, 7.2).
fn time_of(event: &Map<String, Value>) -> Result<Time, SetErr> {
    let start = event
        .get("start")
        .and_then(Value::as_str)
        .and_then(parse_local)
        .ok_or_else(|| invalid("start must be a LocalDateTime", "start"))?;
    let all_day = match event.get("showWithoutTime") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => {
            return Err(invalid(
                "showWithoutTime must be a boolean",
                "showWithoutTime",
            ));
        }
    };
    let zone = match event.get("timeZone") {
        None | Some(Value::Null) => Zone::Floating,
        Some(Value::String(name)) if name == "Etc/UTC" || name == "UTC" => Zone::Utc,
        Some(Value::String(name)) => {
            let zone = TimeZone::get(name).map_err(|_| invalid("unknown time zone", "timeZone"))?;
            let iana = zone.iana_name().unwrap_or(name).to_owned();
            Zone::Named(iana)
        }
        Some(_) => return Err(invalid("timeZone must be a string", "timeZone")),
    };
    let duration = match event.get("duration") {
        None | Some(Value::Null) if all_day => Duration {
            negative: false,
            days: 1,
            seconds: 0,
        },
        None | Some(Value::Null) => Duration::default(),
        Some(Value::String(text)) => parse_duration(text)
            .ok_or_else(|| invalid("duration must be a Duration", "duration"))?,
        Some(_) => return Err(invalid("duration must be a Duration", "duration")),
    };
    if all_day {
        let shaped = start.time() == jiff::civil::Time::midnight()
            && zone == Zone::Floating
            && duration.seconds == 0
            && duration.days >= 1;
        if !shaped {
            return Err(set_error(
                "invalidProperties",
                "an all-day event starts at T00:00:00, has no time zone and lasts whole days",
                &["showWithoutTime", "start", "timeZone", "duration"],
            ));
        }
    }
    let year = start.year();
    if !(1900..2100).contains(&year) {
        return Err(invalid("dates are 1900 to 2099", "start"));
    }
    Ok(Time {
        start,
        zone,
        all_day,
        days: duration.days,
        seconds: duration.seconds,
    })
}

fn date_line(name: &str, local: DateTime, time: &Time) -> Line {
    let mut out = line(name, "");
    if time.all_day {
        set_param(&mut out, "VALUE", "DATE");
        out.value = DateOrDateTime::Date(local.date()).to_value();
        return out;
    }
    match &time.zone {
        Zone::Floating => {
            out.value = DateOrDateTime::DateTime {
                local,
                utc: false,
                tzid: None,
            }
            .to_value()
        }
        Zone::Utc => {
            out.value = DateOrDateTime::DateTime {
                local,
                utc: true,
                tzid: None,
            }
            .to_value()
        }
        Zone::Named(name) => {
            set_param(&mut out, "TZID", name);
            out.value = DateOrDateTime::DateTime {
                local,
                utc: false,
                tzid: None,
            }
            .to_value();
        }
    }
    out
}

/// DTSTART and DTEND for a time (DURATION goes; the end is always DTEND).
fn write_time(component: &mut Component, time: &Time) -> Result<(), SetErr> {
    let end = time
        .start
        .checked_add(jiff::Span::new().days(time.days))
        .and_then(|end| end.checked_add(jiff::SignedDuration::from_secs(time.seconds)))
        .map_err(|_| invalid("duration is out of range", "duration"))?;
    let start_line = date_line("DTSTART", time.start, time);
    let end_line = date_line("DTEND", end, time);
    ic::remove_props(component, "DURATION");
    replace_or_insert(component, start_line);
    replace_or_insert(component, end_line);
    Ok(())
}

/// Replaces the first line of that name in place, or appends.
fn replace_or_insert(component: &mut Component, new: Line) {
    ic::set_prop(component, new);
}

fn text_line(
    component: &mut Component,
    name: &str,
    value: &Value,
    property: &str,
    max: usize,
) -> Result<(), SetErr> {
    match value {
        Value::Null => ic::remove_props(component, name),
        Value::String(text) if text.is_empty() => ic::remove_props(component, name),
        Value::String(text) if text.chars().count() <= max => {
            let mut new = ic::prop(component, name)
                .cloned()
                .unwrap_or_else(|| line(name, ""));
            // Language and alternate representations described the old text.
            new.params
                .retain(|p| p.name != "ALTREP" && p.name != "LANGUAGE");
            new.value = value::escape(text);
            ic::set_prop(component, new);
        }
        Value::String(_) => return Err(invalid(format!("{property} is too long"), property)),
        _ => return Err(invalid(format!("{property} must be a string"), property)),
    }
    Ok(())
}

fn location_value(value: &Value) -> Result<Option<String>, SetErr> {
    let bad = || {
        invalid(
            "locations holds at most one location, with a name",
            "locations",
        )
    };
    match value {
        Value::Null => Ok(None),
        Value::Object(map) if map.is_empty() => Ok(None),
        Value::Object(map) if map.len() == 1 => {
            let (_, location) = map.iter().next().ok_or_else(bad)?;
            let Value::Object(location) = location else {
                return Err(bad());
            };
            for key in location.keys() {
                if key != "@type" && key != "name" {
                    return Err(bad());
                }
            }
            match location.get("name") {
                Some(Value::String(name)) => Ok(Some(name.clone())),
                None | Some(Value::Null) => Ok(None),
                _ => Err(bad()),
            }
        }
        _ => Err(bad()),
    }
}

/// A participant from JSON, checked. Returns (address, line fields).
struct ParticipantIn {
    address: String,
    name: Option<String>,
    owner: bool,
    role: Option<&'static str>,
    partstat: Option<String>,
    rsvp: Option<bool>,
}

fn participant_in(value: &Value) -> Result<ParticipantIn, SetErr> {
    let bad = |why: &str| invalid(format!("participants: {why}"), "participants");
    let Value::Object(p) = value else {
        return Err(bad("each participant is an object"));
    };
    let mut out = ParticipantIn {
        address: String::new(),
        name: None,
        owner: false,
        role: None,
        partstat: None,
        rsvp: None,
    };
    for (key, val) in p {
        match key.as_str() {
            "@type" | "email" | "kind" => {}
            "calendarAddress" => {
                let text = val.as_str().ok_or_else(|| bad("calendarAddress"))?;
                let address = value::cal_address(text)
                    .filter(|a| rp_mail::valid_address(a))
                    .ok_or_else(|| bad("calendarAddress must be a mailto: address"))?;
                out.address = address;
            }
            "name" => out.name = val.as_str().map(str::to_owned),
            "isOwner" => out.owner = val.as_bool().unwrap_or(false),
            "role" => {
                out.role = Some(
                    val.as_str()
                        .and_then(role_ical)
                        .ok_or_else(|| bad("role"))?,
                )
            }
            "participationStatus" => {
                let status = val
                    .as_str()
                    .filter(|s| PARTSTATS.contains(s))
                    .ok_or_else(|| bad("participationStatus"))?;
                out.partstat = Some(status.to_ascii_uppercase());
            }
            "expectReply" => out.rsvp = Some(val.as_bool().ok_or_else(|| bad("expectReply"))?),
            "roles" | "sendTo" => {}
            other => return Err(bad(&format!("{other} is not supported"))),
        }
    }
    if out.address.is_empty() {
        return Err(bad("calendarAddress is required"));
    }
    Ok(out)
}

/// Writes one participant onto its existing line (keeping parameters we do
/// not show) or a new one.
fn write_attendee(existing: Option<&Line>, p: &ParticipantIn) -> Line {
    let mut out = existing
        .cloned()
        .unwrap_or_else(|| line("ATTENDEE", value::mailto(&p.address)));
    out.name = "ATTENDEE".into();
    if existing.is_none() || ic::address(&out).as_deref() != Some(p.address.as_str()) {
        out.value = value::mailto(&p.address);
    }
    match p.name.as_deref().filter(|n| !n.is_empty()) {
        Some(name) => set_param(&mut out, "CN", name),
        None => ic::remove_param(&mut out, "CN"),
    }
    // Only what the JSON changes is written, so untouched lines keep
    // their parameters exactly.
    let shown_role = existing.map(role_json).unwrap_or("required");
    if let Some(role) = p.role
        && role_ical(shown_role) != Some(role)
    {
        set_param(&mut out, "ROLE", role);
    }
    let shown = existing.map(ic::partstat);
    let partstat = p.partstat.clone().unwrap_or_else(|| {
        shown.clone().unwrap_or_else(|| {
            if p.owner {
                "ACCEPTED".into()
            } else {
                "NEEDS-ACTION".into()
            }
        })
    });
    if shown.as_deref() != Some(partstat.as_str())
        || existing.is_some_and(|l| ic::param(l, "PARTSTAT").is_some())
        || existing.is_none()
    {
        set_param(&mut out, "PARTSTAT", &partstat);
    }
    let rsvp_now = ic::param(&out, "RSVP").is_some_and(|v| v.eq_ignore_ascii_case("TRUE"));
    match p.rsvp {
        Some(true) if !rsvp_now => set_param(&mut out, "RSVP", "TRUE"),
        Some(false) if rsvp_now => ic::remove_param(&mut out, "RSVP"),
        _ => {}
    }
    out
}

fn write_participants(
    component: &mut Component,
    value: &Value,
    mine: &[String],
    check_owner: bool,
) -> Result<(), SetErr> {
    let entries = match value {
        Value::Null => Map::new(),
        Value::Object(map) => map.clone(),
        _ => return Err(invalid("participants must be an object", "participants")),
    };
    let mut people = Vec::new();
    for entry in entries.values() {
        people.push(participant_in(entry)?);
    }
    if people.len() > rp_calendar::MAX_ATTENDEES {
        return Err(invalid("at most 100 participants", "participants"));
    }
    let mut seen = Vec::new();
    for p in &people {
        if seen.contains(&p.address) {
            return Err(invalid("an address appears twice", "participants"));
        }
        seen.push(p.address.clone());
    }
    let owners: Vec<&ParticipantIn> = people.iter().filter(|p| p.owner).collect();
    if !people.is_empty() && owners.len() != 1 {
        return Err(invalid(
            "exactly one participant must have isOwner",
            "participants",
        ));
    }
    if check_owner
        && let Some(owner) = owners.first()
        && !mine.contains(&owner.address)
    {
        return Err(invalid(
            "the owner must be one of your addresses",
            "participants",
        ));
    }
    // Rebuild ORGANIZER and ATTENDEE lines in place: the first one keeps
    // its position, the others follow it.
    let old: Vec<Line> = component
        .lines
        .iter()
        .filter(|l| l.name == "ATTENDEE" || l.name == "ORGANIZER")
        .cloned()
        .collect();
    let at = component
        .lines
        .iter()
        .position(|l| l.name == "ATTENDEE" || l.name == "ORGANIZER")
        .unwrap_or(component.lines.len());
    component
        .lines
        .retain(|l| l.name != "ATTENDEE" && l.name != "ORGANIZER");
    let mut new_lines = Vec::new();
    if let Some(owner) = owners.first() {
        let previous = old.iter().find(|l| {
            l.name == "ORGANIZER" && ic::address(l).as_deref() == Some(owner.address.as_str())
        });
        let mut organizer = previous
            .cloned()
            .unwrap_or_else(|| line("ORGANIZER", value::mailto(&owner.address)));
        match owner.name.as_deref().filter(|n| !n.is_empty()) {
            Some(name) => set_param(&mut organizer, "CN", name),
            None => ic::remove_param(&mut organizer, "CN"),
        }
        new_lines.push(organizer);
    }
    for p in &people {
        let previous = old.iter().find(|l| {
            l.name == "ATTENDEE" && ic::address(l).as_deref() == Some(p.address.as_str())
        });
        let attendee = write_attendee(previous, p);
        // An unchanged participant keeps its line exactly as it was.
        new_lines.push(match previous {
            Some(previous) if participant_unchanged(previous, &attendee) => previous.clone(),
            _ => attendee,
        });
    }
    let at = at.min(component.lines.len());
    component.lines.splice(at..at, new_lines);
    Ok(())
}

fn participant_unchanged(old: &Line, new: &Line) -> bool {
    let mut a = old.params.clone();
    let mut b = new.params.clone();
    a.sort_by(|x, y| x.name.cmp(&y.name));
    b.sort_by(|x, y| x.name.cmp(&y.name));
    a == b && ic::address(old) == ic::address(new)
}

fn alarm_from(id: &str, value: &Value, existing: Option<&Component>) -> Result<Component, SetErr> {
    let bad = |why: &str| invalid(format!("alerts: {why}"), "alerts");
    let Value::Object(alert) = value else {
        return Err(bad("each alert is an object"));
    };
    let mut trigger_line = line("TRIGGER", "");
    match alert.get("trigger") {
        Some(Value::Object(trigger)) => match trigger.get("@type").and_then(Value::as_str) {
            Some("OffsetTrigger") | None if trigger.contains_key("offset") => {
                let offset = trigger
                    .get("offset")
                    .and_then(Value::as_str)
                    .and_then(Duration::parse)
                    .ok_or_else(|| bad("offset must be a SignedDuration"))?;
                trigger_line.value = offset.to_value();
                match trigger.get("relativeTo").and_then(Value::as_str) {
                    None | Some("start") => {}
                    Some("end") => set_param(&mut trigger_line, "RELATED", "END"),
                    Some(_) => return Err(bad("relativeTo is start or end")),
                }
            }
            Some("AbsoluteTrigger") => {
                let when = trigger
                    .get("when")
                    .and_then(Value::as_str)
                    .and_then(parse_utc)
                    .ok_or_else(|| bad("when must be a UTCDateTime"))?;
                set_param(&mut trigger_line, "VALUE", "DATE-TIME");
                trigger_line.value = ic::utc_value(when);
            }
            _ => return Err(bad("unsupported trigger")),
        },
        _ => return Err(bad("trigger is required")),
    }
    for key in alert.keys() {
        if !["@type", "trigger", "action", "acknowledged", "relativeTo"].contains(&key.as_str()) {
            return Err(bad(&format!("{key} is not supported")));
        }
    }
    match alert.get("action").and_then(Value::as_str) {
        None | Some("display") => {}
        Some(_) => return Err(bad("only display alerts can be written")),
    }
    // A stored alarm keeps its other lines (and its action) when only the
    // trigger or acknowledgement changed.
    let mut alarm = existing.cloned().unwrap_or_else(|| {
        let mut alarm = Component::new("VALARM");
        alarm.push(line("UID", id));
        alarm.push(line("ACTION", "DISPLAY"));
        alarm.push(line("DESCRIPTION", "Reminder"));
        alarm
    });
    ic::set_prop(&mut alarm, trigger_line);
    match alert.get("acknowledged") {
        Some(Value::String(when)) => {
            let when = parse_utc(when).ok_or_else(|| bad("acknowledged must be a UTCDateTime"))?;
            ic::set_prop(&mut alarm, line("ACKNOWLEDGED", ic::utc_value(when)));
        }
        None | Some(Value::Null) => ic::remove_props(&mut alarm, "ACKNOWLEDGED"),
        Some(_) => return Err(bad("acknowledged must be a UTCDateTime")),
    }
    Ok(alarm)
}

fn write_alerts(component: &mut Component, old: &Value, new: &Value) -> Result<(), SetErr> {
    let as_map = |v: &Value| match v {
        Value::Object(map) => Ok(map.clone()),
        Value::Null => Ok(Map::new()),
        _ => Err(invalid("alerts must be an object", "alerts")),
    };
    let (old, new) = (as_map(old)?, as_map(new)?);
    let existing: Vec<(String, Component)> = alert_ids(component)
        .into_iter()
        .map(|(id, alarm)| (id, alarm.clone()))
        .collect();
    let mut alarms = Vec::new();
    for (id, alarm) in &existing {
        match new.get(id) {
            None => {}
            Some(value) if old.get(id) == Some(value) => alarms.push(alarm.clone()),
            Some(value) => alarms.push(alarm_from(id, value, Some(alarm))?),
        }
    }
    for (id, value) in &new {
        if !existing.iter().any(|(known, _)| known == id) {
            // The server names alarms it writes (section 5.4).
            let uid = uuid::Uuid::new_v4().simple().to_string();
            alarms.push(alarm_from(&uid, value, None)?);
        }
    }
    let mut others: Vec<Component> = component
        .children
        .iter()
        .filter(|c| c.name != "VALARM")
        .cloned()
        .collect();
    others.extend(alarms);
    component.children = others;
    Ok(())
}

fn write_related(component: &mut Component, value: &Value) -> Result<(), SetErr> {
    let bad = || {
        invalid(
            "relatedTo only links the parts of a split series",
            "relatedTo",
        )
    };
    ic::remove_props(component, "RELATED-TO");
    let Value::Object(map) = value else {
        return if value.is_null() { Ok(()) } else { Err(bad()) };
    };
    for (uid, relation) in map {
        let kinds = relation
            .get("relation")
            .and_then(Value::as_object)
            .ok_or_else(bad)?;
        for (kind, on) in kinds {
            if on != &json!(true) || (kind != "first" && kind != "next") {
                return Err(bad());
            }
            let mut related = line("RELATED-TO", uid.clone());
            set_param(&mut related, "RELTYPE", &kind.to_ascii_uppercase());
            component.lines.push(related);
        }
    }
    Ok(())
}

/// Writes the JSON properties of one component that differ between `old`
/// and `new`. `old` is the projection of the component as stored (empty
/// for a new one).
pub(crate) fn write_component(
    component: &mut Component,
    old: &Map<String, Value>,
    new: &Map<String, Value>,
    mine: &[String],
    check_owner: bool,
) -> Result<(), SetErr> {
    let changed = |key: &str| old.get(key) != new.get(key);
    let null = Value::Null;
    let get = |key: &str| new.get(key).unwrap_or(&null);
    if ["start", "timeZone", "duration", "showWithoutTime"]
        .iter()
        .any(|k| changed(k))
    {
        write_time(component, &time_of(new)?)?;
    }
    if changed("title") {
        text_line(component, "SUMMARY", get("title"), "title", 1024)?;
    }
    if changed("description") {
        text_line(
            component,
            "DESCRIPTION",
            get("description"),
            "description",
            32_768,
        )?;
    }
    if changed("status") {
        match get("status") {
            Value::Null => ic::remove_props(component, "STATUS"),
            Value::String(s) if ["confirmed", "tentative", "cancelled"].contains(&s.as_str()) => {
                ic::set_value(component, "STATUS", s.to_ascii_uppercase());
            }
            _ => {
                return Err(invalid(
                    "status is confirmed, tentative or cancelled",
                    "status",
                ));
            }
        }
    }
    if changed("freeBusyStatus") {
        match get("freeBusyStatus").as_str() {
            Some("busy") | None => ic::set_value(component, "TRANSP", "OPAQUE"),
            Some("free") => ic::set_value(component, "TRANSP", "TRANSPARENT"),
            Some(_) => return Err(invalid("freeBusyStatus is busy or free", "freeBusyStatus")),
        }
    }
    if changed("privacy") {
        match get("privacy").as_str() {
            Some("public") | None => ic::set_value(component, "CLASS", "PUBLIC"),
            Some("private") => ic::set_value(component, "CLASS", "PRIVATE"),
            Some(_) => return Err(invalid("privacy is public or private", "privacy")),
        }
    }
    if changed("locations") {
        match location_value(get("locations"))? {
            Some(name) => text_line(component, "LOCATION", &json!(name), "locations", 1024)?,
            None => ic::remove_props(component, "LOCATION"),
        }
    }
    if changed("participants") {
        write_participants(component, get("participants"), mine, check_owner)?;
    }
    if changed("alerts") {
        write_alerts(component, old.get("alerts").unwrap_or(&null), get("alerts"))?;
    }
    if changed("relatedTo") {
        write_related(component, get("relatedTo"))?;
    }
    if changed("recurrenceRule") {
        match get("recurrenceRule") {
            Value::Null => ic::remove_props(component, "RRULE"),
            rule => {
                let time = time_of(new)?;
                ic::set_prop(component, line("RRULE", rule_ical(rule, &time)?));
            }
        }
    }
    Ok(())
}

/// Checks that only writable properties changed between two projections.
pub(crate) fn check_writable(
    old: &Map<String, Value>,
    new: &Map<String, Value>,
) -> Result<(), SetErr> {
    for key in new.keys().chain(old.keys()) {
        if old.get(key) == new.get(key) {
            continue;
        }
        if WRITABLE.contains(&key.as_str()) {
            continue;
        }
        if key == "isDraft" && new.get(key) == Some(&json!(false)) {
            continue;
        }
        if key == "useDefaultAlerts" && new.get(key) == Some(&json!(false)) {
            continue;
        }
        if SERVER_SET.contains(&key.as_str()) {
            return Err(invalid(format!("{key} is set by the server"), key));
        }
        return Err(invalid(format!("{key} is not supported"), key));
    }
    Ok(())
}

/// The recurrence id keys of `recurrenceOverrides`, parsed.
fn override_key(key: &str) -> Result<DateTime, SetErr> {
    parse_local(key).ok_or_else(|| {
        invalid(
            "recurrenceOverrides keys are LocalDateTimes",
            "recurrenceOverrides",
        )
    })
}

/// Writes changed `recurrenceOverrides` entries: exclusions (EXDATE),
/// added dates (RDATE) and override components.
pub(crate) fn write_overrides(
    object: &mut IcalObject,
    old: &Map<String, Value>,
    new: &Map<String, Value>,
    view: &View<'_>,
) -> Result<(), SetErr> {
    let as_map = |v: Option<&Value>| match v {
        Some(Value::Object(map)) => Ok(map.clone()),
        None | Some(Value::Null) => Ok(Map::new()),
        _ => Err(invalid(
            "recurrenceOverrides must be an object",
            "recurrenceOverrides",
        )),
    };
    let (before, after) = (
        as_map(old.get("recurrenceOverrides"))?,
        as_map(new.get("recurrenceOverrides"))?,
    );
    if before == after {
        return Ok(());
    }
    let master_index = object
        .root
        .children
        .iter()
        .position(|c| c.name == "VEVENT" && ic::prop(c, "RECURRENCE-ID").is_none())
        .ok_or_else(|| {
            invalid(
                "only a recurring event has overrides",
                "recurrenceOverrides",
            )
        })?;
    let master_time = read_time(object, &object.root.children[master_index])
        .ok_or_else(|| invalid("the event has no start", "start"))?;
    let master_json = component_json(object, &object.root.children[master_index], view);
    let mut keys: Vec<&String> = before.keys().chain(after.keys()).collect();
    keys.sort();
    keys.dedup();
    for key in keys {
        let (was, now) = (before.get(key), after.get(key));
        if was == now {
            continue;
        }
        let local = override_key(key)?;
        let excluded = |v: Option<&Value>| v.and_then(|v| v.get("excluded")) == Some(&json!(true));
        // Undo what the old entry was.
        remove_date(object, master_index, "EXDATE", local);
        if now.is_none() || excluded(now) {
            remove_date(object, master_index, "RDATE", local);
            remove_override(object, local);
        }
        let Some(now) = now else {
            continue;
        };
        if excluded(Some(now)) {
            let exdate = ic::like_master_start(object, "EXDATE", local);
            object.root.children[master_index].lines.push(exdate);
            continue;
        }
        let Value::Object(patch) = now else {
            return Err(invalid(
                "an override is a PatchObject",
                "recurrenceOverrides",
            ));
        };
        for name in patch.keys() {
            let top = name.split('/').next().unwrap_or(name);
            if !OVERRIDABLE.contains(&top) && name != "excluded" {
                return Err(invalid(
                    format!("{top} cannot be overridden"),
                    "recurrenceOverrides",
                ));
            }
        }
        let generated = rp_ical::recur::is_instance(object, &local)
            || object
                .overrides()
                .any(|o| ic::recurrence_local(object, o) == Some(local));
        if !generated {
            let rdate = ic::like_master_start(object, "RDATE", local);
            object.root.children[master_index].lines.push(rdate);
        }
        // The instance as the master describes it, then the patch.
        let mut desired = master_json.clone();
        for (k, v) in time_json(&instance_time(&master_time, local)) {
            desired.insert(k.into(), v);
        }
        apply_patch_object(&mut desired, patch)?;
        let position = object
            .root
            .children
            .iter()
            .position(|c| c.name == "VEVENT" && ic::recurrence_local(object, c) == Some(local));
        let mut component = match position {
            Some(at) => object.root.children[at].clone(),
            None => rp_calendar::sched::itip::instance_of(object, local)
                .ok_or_else(|| invalid("not an instance of the event", "recurrenceOverrides"))?,
        };
        let current = component_json(object, &component, view);
        let current: Map<String, Value> = current
            .into_iter()
            .filter(|(k, _)| OVERRIDABLE.contains(&k.as_str()) || k == "timeZone")
            .collect();
        let mut target = desired.clone();
        target.insert(
            "timeZone".into(),
            master_json.get("timeZone").cloned().unwrap_or(Value::Null),
        );
        target.retain(|k, _| OVERRIDABLE.contains(&k.as_str()) || k == "timeZone");
        write_component(&mut component, &current, &target, view.mine, false)?;
        match position {
            Some(at) => object.root.children[at] = component,
            None => object.root.children.push(component),
        }
    }
    Ok(())
}

fn remove_date(object: &mut IcalObject, master: usize, name: &str, local: DateTime) {
    let zone = ic::master_zone(object, &TimeZone::UTC);
    let snapshot = object.clone();
    let component = &mut object.root.children[master];
    let mut kept = Vec::new();
    for line in std::mem::take(&mut component.lines) {
        if line.name != name {
            kept.push(line);
            continue;
        }
        let values: Vec<DateOrDateTime> = DateOrDateTime::list(&line)
            .into_iter()
            .filter(|v| {
                let mut single = line.clone();
                single.value = v.to_value();
                let at = if v.is_date() {
                    Some(v.local())
                } else {
                    ic::local_in(&snapshot, &single, &zone)
                };
                at != Some(local) && !(v.is_date() && v.local().date() == local.date())
            })
            .collect();
        if values.is_empty() {
            continue;
        }
        let mut line = line;
        let text: Vec<String> = values.iter().map(DateOrDateTime::to_value).collect();
        let joined = text.join(",");
        if joined != line.value {
            line.value = joined;
        }
        kept.push(line);
    }
    component.lines = kept;
}

fn remove_override(object: &mut IcalObject, local: DateTime) {
    let snapshot = object.clone();
    object.root.children.retain(|c| {
        c.name != "VEVENT"
            || ic::prop(c, "RECURRENCE-ID").is_none()
            || ic::recurrence_local(&snapshot, c) != Some(local)
    });
}

/// Applies a JSCalendar PatchObject (keys are JSON pointers without the
/// leading slash) to an object (RFC 8620 §5.3 semantics).
pub(crate) fn apply_patch_object(
    target: &mut Map<String, Value>,
    patch: &Map<String, Value>,
) -> Result<(), SetErr> {
    let bad = |why: String| set_error("invalidPatch", why, &[]);
    let keys: Vec<&String> = patch.keys().collect();
    for a in &keys {
        for b in &keys {
            if a != b && b.starts_with(&format!("{a}/")) {
                return Err(bad(format!("{a} and {b} overlap")));
            }
        }
    }
    for (path, value) in patch {
        let tokens: Vec<String> = path
            .split('/')
            .map(|t| t.replace("~1", "/").replace("~0", "~"))
            .collect();
        let (last, parents) = tokens
            .split_last()
            .ok_or_else(|| bad("empty path".into()))?;
        let mut node = &mut *target;
        for token in parents {
            node = match node.get_mut(token) {
                Some(Value::Object(inner)) => inner,
                _ => return Err(bad(format!("{path}: {token} is not an object"))),
            };
        }
        if value.is_null() {
            node.remove(last);
        } else {
            node.insert(last.clone(), value.clone());
        }
    }
    Ok(())
}

/// A new event object from a `create` request (without calendarIds).
pub(crate) fn new_object(
    event: &Map<String, Value>,
    uid: &str,
    mine: &[String],
    now: i64,
) -> Result<IcalObject, SetErr> {
    if !event.contains_key("start") {
        return Err(invalid("start is required", "start"));
    }
    let mut object = ic::calendar(None);
    let mut component = ic::vevent();
    component.push(line("UID", uid));
    component.push(line("DTSTAMP", ic::utc_value(now)));
    component.push(line("CREATED", ic::utc_value(now)));
    component.push(line("LAST-MODIFIED", ic::utc_value(now)));
    component.push(line("SEQUENCE", "0"));
    let empty = Map::new();
    let mut given = event.clone();
    given.remove("recurrenceOverrides");
    if !given.contains_key("duration")
        && !given
            .get("showWithoutTime")
            .is_some_and(|v| v == &json!(true))
    {
        given.insert("duration".into(), json!("PT0S"));
    }
    write_component(&mut component, &empty, &given, mine, true)?;
    if let Some(status) = given.get("status")
        && status.is_null()
    {
        ic::set_value(&mut component, "STATUS", "CONFIRMED");
    }
    object.root.children.push(component);
    let view = View {
        mine,
        sharee: false,
    };
    let base = Map::new();
    let mut with_overrides = Map::new();
    if let Some(overrides) = event.get("recurrenceOverrides") {
        with_overrides.insert("recurrenceOverrides".into(), overrides.clone());
    }
    write_overrides(&mut object, &base, &with_overrides, &view)?;
    ensure_timezones(&mut object);
    Ok(object)
}

/// Every TZID the object uses has a VTIMEZONE (section 7.1).
pub(crate) fn ensure_timezones(object: &mut IcalObject) {
    let missing: Vec<String> =
        ic::used_tzids(object)
            .into_iter()
            .filter(|tzid| {
                !object.root.children.iter().any(|c| {
                    c.name == "VTIMEZONE" && ic::prop_value(c, "TZID") == Some(tzid.as_str())
                })
            })
            .collect();
    if missing.is_empty() {
        return;
    }
    let year = object
        .master()
        .and_then(|m| read_time(object, m))
        .map(|t| t.start.year())
        .unwrap_or(2026);
    let mut zones = Vec::new();
    for tzid in missing {
        if let Some(zone) = rp_ical::tz::vtimezone(&tzid, year) {
            zones.push(zone);
        }
    }
    object.root.children.splice(0..0, zones);
}

/// A change to the master reaches the overrides that did not override
/// that property, so every instance shows it. Times are left alone: an
/// override's RECURRENCE-ID names the instance it replaces.
pub(crate) fn propagate(
    object: &mut IcalObject,
    old_master: &Map<String, Value>,
    new_master: &Map<String, Value>,
    view: &View<'_>,
) -> Result<(), SetErr> {
    const FOLLOW: &[&str] = &[
        "title",
        "description",
        "locations",
        "status",
        "freeBusyStatus",
        "participants",
        "alerts",
        "privacy",
    ];
    let changed: Vec<&str> = FOLLOW
        .iter()
        .copied()
        .filter(|k| old_master.get(*k) != new_master.get(*k))
        .collect();
    if changed.is_empty() {
        return Ok(());
    }
    let snapshot = object.clone();
    for component in object.root.children.iter_mut() {
        if component.name != "VEVENT" || ic::prop(component, "RECURRENCE-ID").is_none() {
            continue;
        }
        let current = component_json(&snapshot, component, view);
        let mut target = current.clone();
        for key in &changed {
            if current.get(*key) == old_master.get(*key) {
                match new_master.get(*key) {
                    Some(value) => target.insert((*key).into(), value.clone()),
                    None => target.remove(*key),
                };
            }
        }
        write_component(component, &current, &target, view.mine, false)?;
    }
    Ok(())
}

/// The server's bookkeeping on a changed component (section 5.6).
pub(crate) fn touch(object: &mut IcalObject, now: i64) {
    for event in ic::events_mut(object) {
        ic::set_value(event, "DTSTAMP", ic::utc_value(now));
        ic::set_value(event, "LAST-MODIFIED", ic::utc_value(now));
    }
}

#[cfg(test)]
mod tests;
