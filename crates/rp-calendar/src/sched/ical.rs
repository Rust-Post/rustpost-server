//! Helpers over the iCalendar model of `rp-ical`, for scheduling and for
//! the JMAP projection.

use rp_ical::jiff;

use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use rp_ical::value::{self, DateOrDateTime};
use rp_ical::{Component, IcalObject, Line};

pub fn props<'a>(component: &'a Component, name: &'a str) -> impl Iterator<Item = &'a Line> {
    component.lines.iter().filter(move |line| line.name == name)
}

pub fn prop<'a>(component: &'a Component, name: &str) -> Option<&'a Line> {
    component.lines.iter().find(|line| line.name == name)
}

pub fn prop_value<'a>(component: &'a Component, name: &str) -> Option<&'a str> {
    prop(component, name).map(|line| line.value.as_str())
}

/// The unescaped TEXT value of a property.
pub fn text(component: &Component, name: &str) -> Option<String> {
    prop(component, name).map(|line| value::text(&line.value))
}

pub fn param<'a>(line: &'a Line, name: &str) -> Option<&'a str> {
    line.param(name)
}

pub fn set_param(line: &mut Line, name: &str, value: &str) {
    line.set_param(name, value);
}

pub fn remove_param(line: &mut Line, name: &str) {
    line.remove_param(name);
}

pub fn line(name: &str, value: impl Into<String>) -> Line {
    Line::new(name, value)
}

/// The DATE or DATE-TIME of a line's (first) value, with its TZID.
pub fn date_value(line: &Line) -> Option<DateOrDateTime> {
    DateOrDateTime::from_line(line)
}

/// A bare value (no parameters): `20261201`, `20261201T100000`, `…Z`.
pub fn parse_value(value: &str) -> Option<DateOrDateTime> {
    DateOrDateTime::parse(value, false, None)
}

/// Replaces the first line called `name` (dropping any others), or adds
/// one at the end.
pub fn set_prop(component: &mut Component, new: Line) {
    match component
        .lines
        .iter()
        .position(|line| line.name == new.name)
    {
        Some(at) => {
            component.lines[at] = new.clone();
            let mut seen = false;
            component.lines.retain(|line| {
                if line.name != new.name {
                    return true;
                }
                let keep = !seen;
                seen = true;
                keep
            });
        }
        None => component.lines.push(new),
    }
}

pub fn set_value(component: &mut Component, name: &str, value: impl Into<String>) {
    let value = value.into();
    match component.lines.iter_mut().find(|line| line.name == name) {
        Some(line) => line.value = value,
        None => component.lines.push(line(name, value)),
    }
}

pub fn remove_props(component: &mut Component, name: &str) {
    component.lines.retain(|line| line.name != name);
}

/// The VEVENTs of an object, in document order.
pub fn events(object: &IcalObject) -> impl Iterator<Item = &Component> {
    object
        .root
        .children
        .iter()
        .filter(|child| child.name == "VEVENT")
}

pub fn events_mut(object: &mut IcalObject) -> impl Iterator<Item = &mut Component> {
    object
        .root
        .children
        .iter_mut()
        .filter(|child| child.name == "VEVENT")
}

/// `[master, overrides…]`, the list `recur::Instance::component` indexes.
pub fn components(object: &IcalObject) -> impl Iterator<Item = &Component> {
    object.master().into_iter().chain(object.overrides())
}

/// The lowercase email address of a CAL-ADDRESS line.
pub fn address(line: &Line) -> Option<String> {
    value::cal_address(&line.value)
}

pub fn organizer(component: &Component) -> Option<String> {
    prop(component, "ORGANIZER").and_then(address)
}

/// The organizer of the object: the master's, else the first event's.
pub fn object_organizer(object: &IcalObject) -> Option<String> {
    object
        .master()
        .and_then(organizer)
        .or_else(|| events(object).find_map(organizer))
}

pub fn attendee<'a>(component: &'a Component, address: &str) -> Option<&'a Line> {
    props(component, "ATTENDEE").find(|line| self::address(line).as_deref() == Some(address))
}

pub fn attendee_mut<'a>(component: &'a mut Component, address: &str) -> Option<&'a mut Line> {
    component
        .lines
        .iter_mut()
        .find(|line| line.name == "ATTENDEE" && self::address(line).as_deref() == Some(address))
}

/// The attendee addresses of a component, without the organizer.
pub fn attendee_addresses(component: &Component) -> Vec<String> {
    let organizer = organizer(component);
    let mut out: Vec<String> = Vec::new();
    for line in props(component, "ATTENDEE") {
        if let Some(address) = address(line)
            && Some(&address) != organizer.as_ref()
            && !out.contains(&address)
        {
            out.push(address);
        }
    }
    out
}

/// One of `addresses` that is an attendee of the component.
pub fn my_attendee<'a>(component: &'a Component, addresses: &[String]) -> Option<&'a Line> {
    props(component, "ATTENDEE").find(|line| address(line).is_some_and(|a| addresses.contains(&a)))
}

/// A scheduling object has an ORGANIZER and at least one ATTENDEE other
/// than the organizer (section 6.1).
pub fn is_scheduling(object: &IcalObject) -> bool {
    events(object).any(|event| organizer(event).is_some() && !attendee_addresses(event).is_empty())
}

pub fn partstat(line: &Line) -> String {
    param(line, "PARTSTAT")
        .unwrap_or("NEEDS-ACTION")
        .to_ascii_uppercase()
}

pub fn sequence(component: &Component) -> i64 {
    prop_value(component, "SEQUENCE")
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(0)
}

/// A UTC DATE-TIME value as Unix seconds.
pub fn utc_seconds(value: &str) -> Option<i64> {
    match parse_value(value.trim())? {
        DateOrDateTime::DateTime {
            local, utc: true, ..
        } => Some(TimeZone::UTC.to_timestamp(local).ok()?.as_second()),
        _ => None,
    }
}

pub fn dtstamp(component: &Component) -> Option<i64> {
    prop_value(component, "DTSTAMP").and_then(utc_seconds)
}

/// Unix seconds as a UTC DATE-TIME value.
pub fn utc_value(seconds: i64) -> String {
    let local = TimeZone::UTC
        .to_datetime(jiff::Timestamp::from_second(seconds).unwrap_or(jiff::Timestamp::UNIX_EPOCH));
    DateOrDateTime::DateTime {
        local,
        utc: true,
        tzid: None,
    }
    .to_value()
}

/// The text that identifies a component within its object: None for the
/// master, else the RECURRENCE-ID value with its TZID.
pub fn recurrence_key(component: &Component) -> Option<String> {
    let line = prop(component, "RECURRENCE-ID")?;
    Some(match line.param("TZID") {
        Some(tzid) => format!("{tzid}:{}", line.value),
        None => line.value.clone(),
    })
}

pub fn event_by_key<'a>(object: &'a IcalObject, key: Option<&str>) -> Option<&'a Component> {
    events(object).find(|event| recurrence_key(event).as_deref() == key)
}

/// The zone a date-time line is in: its TZID, UTC, or `floating`.
pub fn line_zone(object: &IcalObject, line: &Line, floating: &TimeZone) -> TimeZone {
    match date_value(line) {
        Some(value) => rp_ical::tz::zone_of(&value, object, floating),
        None => floating.clone(),
    }
}

/// The zone of the master's DTSTART (floating and dates: `floating`).
pub fn master_zone(object: &IcalObject, floating: &TimeZone) -> TimeZone {
    match object.master().and_then(|m| prop(m, "DTSTART")) {
        Some(line) => line_zone(object, line, floating),
        None => floating.clone(),
    }
}

/// A date-time line read as wall clock time in `zone` (converting from its
/// own zone when it has one).
pub fn local_in(object: &IcalObject, line: &Line, zone: &TimeZone) -> Option<DateTime> {
    let value = date_value(line)?;
    Some(rp_ical::tz::local_in(&value, object, zone))
}

/// The RECURRENCE-ID of a component as wall clock time in the master's
/// zone, the form `recur::Instance::recurrence_id` has.
pub fn recurrence_local(object: &IcalObject, component: &Component) -> Option<DateTime> {
    let line = prop(component, "RECURRENCE-ID")?;
    let zone = master_zone(object, &TimeZone::UTC);
    local_in(object, line, &zone)
}

/// A line in the shape of the master's DTSTART (same TZID and VALUE),
/// holding `local`: for RECURRENCE-ID and EXDATE values.
pub fn like_master_start(object: &IcalObject, name: &str, local: DateTime) -> Line {
    let start = object
        .master()
        .and_then(|m| prop(m, "DTSTART"))
        .and_then(date_value);
    let value = match start {
        Some(DateOrDateTime::Date(_)) => DateOrDateTime::Date(local.date()),
        Some(DateOrDateTime::DateTime { utc, tzid, .. }) => {
            DateOrDateTime::DateTime { local, utc, tzid }
        }
        None => DateOrDateTime::DateTime {
            local,
            utc: false,
            tzid: None,
        },
    };
    value.to_line(name)
}

/// `YYYYMMDDTHHMMSS`, the recurrence id in instance ids.
pub fn compact(local: DateTime) -> String {
    value::format_date_time(local)
}

/// The TZIDs an object's lines refer to.
pub fn used_tzids(object: &IcalObject) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for event in events(object) {
        for line in &event.lines {
            if let Some(tzid) = line.param("TZID")
                && !out.iter().any(|t| t == tzid)
            {
                out.push(tzid.to_owned());
            }
        }
    }
    out
}

/// A VCALENDAR with VERSION and PRODID, and METHOD when given.
pub fn calendar(method: Option<&str>) -> IcalObject {
    let mut root = Component::new("VCALENDAR");
    root.push(line("VERSION", "2.0"));
    root.push(line("PRODID", rp_ical::PRODID));
    if let Some(method) = method {
        root.push(line("METHOD", method));
    }
    IcalObject { root }
}

/// An empty VEVENT.
pub fn vevent() -> Component {
    Component::new("VEVENT")
}

/// The VTIMEZONEs `target` needs, taken from `source` when it has them,
/// else built from the IANA rules.
pub fn add_timezones(target: &mut IcalObject, source: &IcalObject, year: i16) {
    let mut zones = Vec::new();
    for tzid in used_tzids(target) {
        let own = source.root.children.iter().find(|child| {
            child.name == "VTIMEZONE" && prop_value(child, "TZID") == Some(tzid.as_str())
        });
        match own {
            Some(zone) => zones.push(zone.clone()),
            None => {
                let iana = rp_ical::tz::resolve(&tzid, source).iana;
                if let Some(mut zone) = iana.and_then(|iana| rp_ical::tz::vtimezone(&iana, year)) {
                    set_value(&mut zone, "TZID", tzid.clone());
                    zones.push(zone);
                }
            }
        }
    }
    target.root.children.splice(0..0, zones);
}
