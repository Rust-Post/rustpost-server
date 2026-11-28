//! Building iTIP messages (RFC 5546; docs/calendar.md sections 6.2 and
//! 6.3) from stored objects.

use rp_ical::jiff;

use super::ical::{self as ic, line, set_param, set_value};
use jiff::tz::TimeZone;
use rp_ical::{Component, IcalObject, Line};

/// What an organizer's REQUEST carries of each VEVENT (section 6.2).
const REQUEST_PROPS: &[&str] = &[
    "UID",
    "DTSTAMP",
    "SEQUENCE",
    "ORGANIZER",
    "ATTENDEE",
    "DTSTART",
    "DTEND",
    "DURATION",
    "RRULE",
    "RDATE",
    "EXDATE",
    "RECURRENCE-ID",
    "SUMMARY",
    "DESCRIPTION",
    "LOCATION",
    "STATUS",
    "CLASS",
    "TRANSP",
    "RELATED-TO",
];

/// What a CANCEL carries of each VEVENT.
const CANCEL_PROPS: &[&str] = &[
    "UID",
    "DTSTAMP",
    "SEQUENCE",
    "ORGANIZER",
    "DTSTART",
    "DTEND",
    "DURATION",
    "RRULE",
    "RDATE",
    "EXDATE",
    "RECURRENCE-ID",
    "SUMMARY",
    "LOCATION",
];

/// Scheduling parameters and our own bookkeeping stay on the server.
fn clean_address(source: &Line) -> Line {
    let mut out = source.clone();
    out.params.retain(|param| {
        !param.name.starts_with("SCHEDULE-") && !param.name.starts_with("X-RUSTPOST-")
    });
    out
}

fn clean_attendee(source: &Line) -> Line {
    let mut out = clean_address(source);
    if ic::partstat(&out) == "NEEDS-ACTION" {
        set_param(&mut out, "RSVP", "TRUE");
    }
    out
}

fn filtered(component: &Component, keep: &[&str], now: i64) -> Component {
    let mut out = ic::vevent();
    for source in &component.lines {
        if !keep.contains(&source.name.as_str()) {
            continue;
        }
        out.lines.push(match source.name.as_str() {
            "ATTENDEE" => clean_attendee(source),
            "ORGANIZER" => clean_address(source),
            "DTSTAMP" => line("DTSTAMP", ic::utc_value(now)),
            _ => source.clone(),
        });
    }
    if ic::prop(&out, "DTSTAMP").is_none() {
        out.lines
            .insert(1.min(out.lines.len()), line("DTSTAMP", ic::utc_value(now)));
    }
    if ic::prop(&out, "SEQUENCE").is_none() {
        out.lines
            .push(line("SEQUENCE", ic::sequence(component).to_string()));
    }
    out
}

fn year_of(object: &IcalObject) -> i16 {
    object
        .master()
        .or_else(|| ic::events(object).next())
        .and_then(|event| ic::prop(event, "DTSTART"))
        .and_then(ic::date_value)
        .map(|value| value.local().year())
        .unwrap_or(2026)
}

fn finish(mut message: IcalObject, source: &IcalObject) -> IcalObject {
    let year = year_of(source);
    ic::add_timezones(&mut message, source, year);
    message
}

/// The organizer's REQUEST for one attendee's view of the object.
pub fn request(view: &IcalObject, now: i64) -> IcalObject {
    let mut message = ic::calendar(Some("REQUEST"));
    for event in ic::events(view) {
        message
            .root
            .children
            .push(filtered(event, REQUEST_PROPS, now));
    }
    finish(message, view)
}

/// A CANCEL of the whole event (`instances` empty: every component of the
/// view) for `recipient`, or of the given instances.
pub fn cancel(
    view: &IcalObject,
    recipient: &str,
    instances: &[Component],
    sequence: i64,
    now: i64,
) -> IcalObject {
    let mut message = ic::calendar(Some("CANCEL"));
    let sources: Vec<&Component> = if instances.is_empty() {
        match view.master() {
            Some(master) => vec![master],
            None => ic::events(view).collect(),
        }
    } else {
        instances.iter().collect()
    };
    for source in sources {
        let mut event = filtered(source, CANCEL_PROPS, now);
        set_value(&mut event, "SEQUENCE", sequence.to_string());
        let attendee = ic::attendee(source, recipient)
            .cloned()
            .unwrap_or_else(|| line("ATTENDEE", rp_ical::value::mailto(recipient)));
        event.lines.push(clean_address(&attendee));
        event.lines.push(line("STATUS", "CANCELLED"));
        message.root.children.push(event);
    }
    finish(message, view)
}

/// An instance of the master, as an override component would describe
/// it: for cancelling one instance that has no override.
pub fn instance_of(object: &IcalObject, local: jiff::civil::DateTime) -> Option<Component> {
    let master = object.master()?;
    let mut out = master.clone();
    out.children.clear();
    for name in ["RRULE", "RDATE", "EXDATE", "EXRULE"] {
        ic::remove_props(&mut out, name);
    }
    let start = ic::prop(master, "DTSTART")?;
    let zone = ic::master_zone(object, &TimeZone::UTC);
    let master_local = ic::local_in(object, start, &zone)?;
    let shift = local.duration_since(master_local);
    let mut new_start = ic::like_master_start(object, "DTSTART", local);
    new_start.params = start.params.clone();
    ic::set_prop(&mut out, new_start);
    if let Some(end) = ic::prop(master, "DTEND").cloned() {
        let parsed = ic::date_value(&end);
        if let Some(parsed) = parsed
            && let Ok(shifted) = parsed.local().checked_add(shift)
        {
            let mut end = end.clone();
            end.value = match parsed {
                rp_ical::value::DateOrDateTime::Date(_) => {
                    rp_ical::value::DateOrDateTime::Date(shifted.date()).to_value()
                }
                rp_ical::value::DateOrDateTime::DateTime { utc, tzid, .. } => {
                    rp_ical::value::DateOrDateTime::DateTime {
                        local: shifted,
                        utc,
                        tzid,
                    }
                    .to_value()
                }
            };
            ic::set_prop(&mut out, end);
        }
    }
    let rid = ic::like_master_start(object, "RECURRENCE-ID", local);
    let at = out
        .lines
        .iter()
        .position(|l| l.name == "DTSTART")
        .map_or(out.lines.len(), |at| at + 1);
    out.lines.insert(at, rid);
    Some(out)
}

/// An attendee's REPLY for one component (section 6.3).
pub fn reply(
    source: &IcalObject,
    component: &Component,
    attendee: &Line,
    partstat: &str,
    now: i64,
) -> IcalObject {
    let mut message = ic::calendar(Some("REPLY"));
    let mut event = ic::vevent();
    if let Some(found) = ic::prop(component, "UID") {
        event.lines.push(found.clone());
    }
    event.lines.push(line("DTSTAMP", ic::utc_value(now)));
    event
        .lines
        .push(line("SEQUENCE", ic::sequence(component).to_string()));
    if let Some(organizer) = ic::prop(component, "ORGANIZER") {
        event.lines.push(clean_address(organizer));
    }
    let mut me = clean_address(attendee);
    remove_rsvp(&mut me);
    set_param(&mut me, "PARTSTAT", partstat);
    event.lines.push(me);
    for name in ["RECURRENCE-ID", "DTSTART", "DTEND", "DURATION", "SUMMARY"] {
        if let Some(found) = ic::prop(component, name) {
            event.lines.push(found.clone());
        }
    }
    message.root.children.push(event);
    finish(message, source)
}

fn remove_rsvp(line: &mut Line) {
    ic::remove_param(line, "RSVP");
}

/// The object as `attendee` should see it (section 6.2): the master with
/// the instances they are not part of excluded, and the overrides they are
/// part of. `None` when they are in no component.
pub fn view_for(object: &IcalObject, attendee: &str) -> Option<IcalObject> {
    let mut out = object.clone();
    out.root.children.retain(|child| child.name != "VEVENT");
    let master = object.master();
    let in_master = master.is_some_and(|m| ic::attendee(m, attendee).is_some());
    let mut kept = Vec::new();
    let mut excluded = Vec::new();
    for event in object.overrides() {
        if ic::attendee(event, attendee).is_some() {
            kept.push(event.clone());
        } else if in_master && let Some(local) = ic::recurrence_local(object, event) {
            excluded.push(local);
        }
    }
    if in_master && let Some(master) = master {
        let mut master = master.clone();
        for local in excluded {
            master
                .lines
                .push(ic::like_master_start(object, "EXDATE", local));
        }
        out.root.children.push(master);
    }
    if !in_master && kept.is_empty() {
        return None;
    }
    out.root.children.extend(kept);
    Some(out)
}

/// Every instance the object describes ended before `now`.
pub fn all_past(object: &IcalObject, now: i64) -> bool {
    object
        .index(&TimeZone::UTC)
        .last_end
        .is_some_and(|end| end < now)
}
