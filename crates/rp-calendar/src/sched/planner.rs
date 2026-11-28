//! The scheduling planner (docs/calendar.md sections 6.2 and 6.3): what a
//! change to a scheduling object means for the other participants. Pure:
//! it compares the old and new object and returns the object to store and
//! the outbox rows.

use super::ical::{self as ic, set_param, set_value};
use super::itip;
use crate::{ObjectChange, OutboxMessage, Plan, Planner, Refusal};
use rp_ical::value::DateOrDateTime;
use rp_ical::{Component, IcalObject, Line};
use std::collections::BTreeSet;

pub struct SchedulingPlanner;

impl Planner for SchedulingPlanner {
    fn plan(&self, change: &ObjectChange<'_>) -> Result<Plan, Refusal> {
        let organizer = change
            .new
            .and_then(ic::object_organizer)
            .or_else(|| change.old.and_then(ic::object_organizer));
        let Some(organizer) = organizer else {
            return Ok(Plan {
                schedule_changed: true,
                ..Plan::default()
            });
        };
        if change.owner_addresses.contains(&organizer) {
            Ok(organizer_plan(change, &organizer))
        } else {
            attendee_plan(change, &organizer)
        }
    }
}

/// `SCHEDULE-AGENT` other than `SERVER` means the client does the work.
fn server_agent(line: &Line) -> bool {
    ic::param(line, "SCHEDULE-AGENT").is_none_or(|agent| agent.eq_ignore_ascii_case("SERVER"))
}

fn upper(component: &Component, name: &str) -> Option<String> {
    ic::prop_value(component, name).map(|v| v.trim().to_ascii_uppercase())
}

fn is_cancelled(object: &IcalObject) -> bool {
    object
        .master()
        .or_else(|| ic::events(object).next())
        .is_some_and(|event| upper(event, "STATUS").as_deref() == Some("CANCELLED"))
}

/// A line with its parameters in a fixed order, for comparisons.
fn canonical(line: &Line, drop_params: &[&str]) -> String {
    let mut params: Vec<String> = line
        .params
        .iter()
        .filter(|p| {
            !drop_params.contains(&p.name.as_str())
                && !p.name.starts_with("SCHEDULE-")
                && !p.name.starts_with("X-")
        })
        .map(|p| format!("{}={}", p.name, p.values.join(",")))
        .collect();
    params.sort();
    let value = match line.name.as_str() {
        "ATTENDEE" | "ORGANIZER" => ic::address(line).unwrap_or_else(|| line.value.clone()),
        _ => line.value.clone(),
    };
    format!("{};{}:{}", line.name, params.join(";"), value)
}

/// The values of a multi-valued date property as a set.
fn date_set(component: &Component, name: &str) -> BTreeSet<String> {
    ic::props(component, name)
        .flat_map(|line| {
            let tzid = line.param("TZID").unwrap_or("").to_owned();
            DateOrDateTime::list(line)
                .into_iter()
                .map(move |value| format!("{tzid}:{}", value.to_value()))
        })
        .collect()
}

/// Changes that move the event in time or cancel it (section 6.2 row 2).
const TIME_PROPS: &[&str] = &["DTSTART", "DTEND", "DURATION", "RRULE", "RDATE", "STATUS"];
/// Changes attendees hear about without having to answer again.
const TEXT_PROPS: &[&str] = &["SUMMARY", "DESCRIPTION", "LOCATION"];

fn values(component: &Component, names: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = component
        .lines
        .iter()
        .filter(|line| names.contains(&line.name.as_str()))
        .map(|line| canonical(line, &[]))
        .collect();
    out.sort();
    out
}

fn roles(component: &Component) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = ic::props(component, "ATTENDEE")
        .filter_map(|line| {
            let role = ic::param(line, "ROLE")
                .unwrap_or("REQ-PARTICIPANT")
                .to_ascii_uppercase();
            Some((ic::address(line)?, role))
        })
        .collect();
    out.sort();
    out
}

/// An attendee in both versions has another role (adding and removing
/// attendees is handled per attendee).
fn roles_changed(old: &Component, new: &Component) -> bool {
    let before = roles(old);
    roles(new).iter().any(|(address, role)| {
        before
            .iter()
            .any(|(other, was)| other == address && was != role)
    })
}

fn time_changed(old: &Component, new: &Component) -> bool {
    values(old, TIME_PROPS) != values(new, TIME_PROPS)
}

fn max_sequence(object: &IcalObject) -> i64 {
    ic::events(object).map(ic::sequence).max().unwrap_or(0)
}

/// Every attendee the server schedules for, in order of appearance.
fn scheduled_attendees(object: &IcalObject, organizer: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for event in ic::events(object) {
        for line in ic::props(event, "ATTENDEE") {
            let Some(address) = ic::address(line) else {
                continue;
            };
            if address != organizer && server_agent(line) && !out.contains(&address) {
                out.push(address);
            }
        }
    }
    out
}

fn message(
    method: &str,
    sender: &str,
    recipient: &str,
    uid: &str,
    itip: &IcalObject,
    now: i64,
) -> OutboxMessage {
    OutboxMessage {
        uid: uid.to_owned(),
        method: method.to_owned(),
        sender: sender.to_owned(),
        recipient: recipient.to_owned(),
        itip: itip.to_text(),
        send_email: !itip::all_past(itip, now),
    }
}

fn set_schedule_status(object: &mut IcalObject, attendee: &str, status: &str) {
    for event in ic::events_mut(object) {
        if let Some(line) = ic::attendee_mut(event, attendee) {
            set_param(line, "SCHEDULE-STATUS", status);
        }
    }
}

fn organizer_plan(change: &ObjectChange<'_>, organizer: &str) -> Plan {
    let now = change.now;
    let skip = |address: &str| change.owner_addresses.iter().any(|a| a == address);
    let Some(new) = change.new else {
        // Deleted: everyone hears that it is cancelled, unless it was.
        let Some(old) = change.old else {
            return Plan::default();
        };
        let mut messages = Vec::new();
        if !is_cancelled(old) {
            let uid = old.uid().unwrap_or_default();
            let sequence = max_sequence(old) + 1;
            for attendee in scheduled_attendees(old, organizer) {
                if skip(&attendee) || !rp_mail::valid_address(&attendee) {
                    continue;
                }
                if let Some(view) = itip::view_for(old, &attendee) {
                    let cancel = itip::cancel(&view, &attendee, &[], sequence, now);
                    messages.push(message("CANCEL", organizer, &attendee, uid, &cancel, now));
                }
            }
        }
        return Plan {
            rewritten: None,
            messages,
            schedule_changed: true,
        };
    };

    let old = change.old;
    let mut out = new.clone();
    let uid = new.uid().unwrap_or_default().to_owned();

    // SEQUENCE and PARTSTAT (section 6.2 row 2).
    let mut significant = false;
    let mut retimed: Vec<Option<String>> = Vec::new();
    if let Some(old) = old {
        for event in ic::events(new) {
            let key = ic::recurrence_key(event);
            match ic::event_by_key(old, key.as_deref()) {
                Some(before) => {
                    if time_changed(before, event) {
                        significant = true;
                        retimed.push(key);
                    }
                    let (was, now_set) = (date_set(before, "EXDATE"), date_set(event, "EXDATE"));
                    if !was.is_subset(&now_set) {
                        significant = true;
                    }
                    if now_set.len() > was.len() {
                        significant = true;
                    }
                }
                None => {
                    // A new override: one instance moved or changed.
                    significant = true;
                    retimed.push(key);
                }
            }
        }
        if ic::events(old)
            .any(|before| ic::event_by_key(new, ic::recurrence_key(before).as_deref()).is_none())
        {
            significant = true;
        }
    }
    let client_sequence = max_sequence(new);
    let sequence = match old {
        Some(old) if significant => (max_sequence(old) + 1).max(client_sequence),
        Some(old) => max_sequence(old).max(client_sequence),
        None => client_sequence,
    };
    for event in ic::events_mut(&mut out) {
        if ic::sequence(event) != sequence || ic::prop(event, "SEQUENCE").is_none() && sequence != 0
        {
            set_value(event, "SEQUENCE", sequence.to_string());
        }
        let key = ic::recurrence_key(event);
        let cancelled = upper(event, "STATUS").as_deref() == Some("CANCELLED");
        if retimed.contains(&key) && !cancelled {
            for line in event.lines.iter_mut() {
                if line.name == "ATTENDEE"
                    && ic::address(line).as_deref() != Some(organizer)
                    && ic::partstat(line) != "NEEDS-ACTION"
                {
                    set_param(line, "PARTSTAT", "NEEDS-ACTION");
                }
            }
        }
    }

    let cancelled_now = is_cancelled(&out) && !old.is_some_and(is_cancelled);
    let mut attendees = old
        .map(|old| scheduled_attendees(old, organizer))
        .unwrap_or_default();
    for attendee in scheduled_attendees(&out, organizer) {
        if !attendees.contains(&attendee) {
            attendees.push(attendee);
        }
    }

    let mut messages = Vec::new();
    let mut statuses: Vec<(String, &str)> = Vec::new();
    for attendee in attendees {
        if skip(&attendee) {
            continue;
        }
        if !rp_mail::valid_address(&attendee) {
            statuses.push((attendee, "3.7"));
            continue;
        }
        let before = old.and_then(|old| itip::view_for(old, &attendee));
        let after = itip::view_for(&out, &attendee);
        let delivered = if change.local_attendees.contains(&attendee) {
            "1.2"
        } else {
            "1.1"
        };
        match (before, after) {
            (Some(before), None) => {
                let cancel = itip::cancel(&before, &attendee, &[], sequence, now);
                messages.push(message("CANCEL", organizer, &attendee, &uid, &cancel, now));
            }
            (None, Some(after)) => {
                messages.push(message(
                    "REQUEST",
                    organizer,
                    &attendee,
                    &uid,
                    &itip::request(&after, now),
                    now,
                ));
                statuses.push((attendee, delivered));
            }
            (Some(before), Some(after)) => {
                if cancelled_now {
                    let cancel = itip::cancel(&after, &attendee, &[], sequence, now);
                    messages.push(message("CANCEL", organizer, &attendee, &uid, &cancel, now));
                    continue;
                }
                let (requested, instances) = compare_views(&before, &after);
                if requested {
                    messages.push(message(
                        "REQUEST",
                        organizer,
                        &attendee,
                        &uid,
                        &itip::request(&after, now),
                        now,
                    ));
                    statuses.push((attendee, delivered));
                } else if !instances.is_empty() {
                    let cancel = itip::cancel(&after, &attendee, &instances, sequence, now);
                    messages.push(message("CANCEL", organizer, &attendee, &uid, &cancel, now));
                }
            }
            (None, None) => {}
        }
    }
    for (attendee, status) in statuses {
        set_schedule_status(&mut out, &attendee, status);
    }
    if !messages.is_empty() {
        let stamp = ic::utc_value(now);
        for event in ic::events_mut(&mut out) {
            set_value(event, "DTSTAMP", stamp.clone());
        }
    }
    Plan {
        rewritten: (out != *new).then_some(out),
        messages,
        schedule_changed: true,
    }
}

/// Whether one attendee's view changed in a way that needs a REQUEST, and
/// otherwise the instances that disappeared from it (to cancel).
fn compare_views(before: &IcalObject, after: &IcalObject) -> (bool, Vec<Component>) {
    let mut request = false;
    let mut instances = Vec::new();
    for event in ic::events(after) {
        let Some(old) = ic::event_by_key(before, ic::recurrence_key(event).as_deref()) else {
            request = true;
            continue;
        };
        if time_changed(old, event)
            || values(old, TEXT_PROPS) != values(event, TEXT_PROPS)
            || roles_changed(old, event)
        {
            request = true;
        }
        let (was, now) = (date_set(old, "EXDATE"), date_set(event, "EXDATE"));
        if !was.is_subset(&now) {
            request = true;
        }
        for added in now.difference(&was) {
            let Some(local) = added
                .split_once(':')
                .and_then(|(_, value)| ic::parse_value(value))
                .map(|value| value.local())
            else {
                continue;
            };
            // The instance as the attendee knew it: its override, if any.
            let known = before
                .overrides()
                .find(|o| ic::recurrence_local(before, o) == Some(local));
            match known {
                Some(component) => instances.push(component.clone()),
                None => instances.extend(itip::instance_of(before, local)),
            }
        }
    }
    for old in before.overrides() {
        if ic::event_by_key(after, ic::recurrence_key(old).as_deref()).is_none()
            && !instances.contains(old)
        {
            // Back to the master's version of that instance.
            request = true;
        }
    }
    if request {
        (true, Vec::new())
    } else {
        (false, instances)
    }
}

/// The organizer-owned content of a component, as an attendee may not
/// change it (section 6.3).
fn organizer_data(component: &Component, mine: &[String]) -> Vec<String> {
    const OWN: &[&str] = &[
        "DTSTAMP",
        "LAST-MODIFIED",
        "CREATED",
        "SEQUENCE",
        "TRANSP",
        "EXDATE",
        "ACKNOWLEDGED",
    ];
    let mut out: Vec<String> = component
        .lines
        .iter()
        .filter(|line| !OWN.contains(&line.name.as_str()) && !line.name.starts_with("X-"))
        .filter(|line| {
            line.name != "ATTENDEE" || !ic::address(line).is_some_and(|a| mine.contains(&a))
        })
        .map(|line| canonical(line, &[]))
        .collect();
    out.sort();
    out
}

/// The same for a new override, compared with the master it copies.
fn instance_data(component: &Component, mine: &[String]) -> Vec<String> {
    const TIME: &[&str] = &[
        "DTSTART",
        "DTEND",
        "DURATION",
        "RECURRENCE-ID",
        "RRULE",
        "RDATE",
    ];
    organizer_data(component, mine)
        .into_iter()
        .filter(|line| {
            !TIME
                .iter()
                .any(|name| line.starts_with(&format!("{name};")))
        })
        .collect()
}

fn attendee_plan(change: &ObjectChange<'_>, organizer: &str) -> Result<Plan, Refusal> {
    let now = change.now;
    let mine = change.owner_addresses;
    let reference = change.new.or(change.old);
    let organizer_line =
        reference.and_then(|object| ic::events(object).find_map(|e| ic::prop(e, "ORGANIZER")));
    let send = organizer_line.is_none_or(server_agent) && !mine.iter().any(|a| a == organizer);
    let mut messages = Vec::new();
    let mut reply = |object: &IcalObject, component: &Component, line: &Line, partstat: &str| {
        let Some(sender) = ic::address(line) else {
            return;
        };
        let uid = object.uid().unwrap_or_default();
        let itip = itip::reply(object, component, line, partstat, now);
        messages.push(message("REPLY", &sender, organizer, uid, &itip, now));
    };

    let Some(new) = change.new else {
        // The copy was deleted: a decline, unless it says nothing new.
        if let Some(old) = change.old
            && change.schedule_reply
            && !is_cancelled(old)
        {
            let main = old.master().or_else(|| ic::events(old).next());
            if let Some(main) = main
                && let Some(line) = ic::my_attendee(main, mine)
                && ic::partstat(line) != "DECLINED"
                && send
            {
                reply(old, main, line, "DECLINED");
            }
        }
        return Ok(Plan {
            messages,
            schedule_changed: true,
            ..Plan::default()
        });
    };

    let Some(old) = change.old else {
        // A copy the attendee stores themselves, as acting on an
        // invitation does: answer with what it says.
        if send {
            for event in ic::events(new) {
                if let Some(line) = ic::my_attendee(event, mine) {
                    let partstat = ic::partstat(line);
                    if partstat != "NEEDS-ACTION" {
                        reply(new, event, line, &partstat);
                    }
                }
            }
        }
        return Ok(Plan {
            messages,
            schedule_changed: true,
            ..Plan::default()
        });
    };

    for event in ic::events(new) {
        let key = ic::recurrence_key(event);
        let before = ic::event_by_key(old, key.as_deref());
        let allowed = match before {
            Some(before) => organizer_data(before, mine) == organizer_data(event, mine),
            None => old
                .master()
                .is_some_and(|master| instance_data(master, mine) == instance_data(event, mine)),
        };
        if !allowed {
            return Err(Refusal::NotOrganizerChange);
        }
        let Some(line) = ic::my_attendee(event, mine) else {
            continue;
        };
        let was = before
            .or(old.master())
            .and_then(|before| ic::my_attendee(before, mine))
            .map(ic::partstat)
            .unwrap_or_else(|| "NEEDS-ACTION".into());
        let partstat = ic::partstat(line);
        if partstat != was && partstat != "NEEDS-ACTION" && send {
            reply(new, event, line, &partstat);
        }
    }
    // An instance the attendee deleted is declined.
    if let (Some(before), Some(after)) = (old.master(), new.master()) {
        let (was, now_set) = (date_set(before, "EXDATE"), date_set(after, "EXDATE"));
        if !was.is_subset(&now_set) {
            return Err(Refusal::NotOrganizerChange);
        }
        for added in now_set.difference(&was) {
            let Some((_, value)) = added.split_once(':') else {
                continue;
            };
            let Some(value) = ic::parse_value(value) else {
                continue;
            };
            if let Some(instance) = itip::instance_of(old, value.local())
                && let Some(line) = ic::my_attendee(&instance, mine)
                && send
            {
                reply(old, &instance, line, "DECLINED");
            }
        }
    }
    Ok(Plan {
        rewritten: None,
        messages,
        schedule_changed: false,
    })
}
