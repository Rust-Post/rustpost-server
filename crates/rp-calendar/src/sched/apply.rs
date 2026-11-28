//! Applying an iTIP message to the recipient's copy of an event
//! (docs/calendar.md section 6.4). The same function serves local
//! delivery, verified inbound email and `CalendarInvite/act`. It is pure:
//! the caller loads the copy and stores the result.

use rp_ical::jiff;

use super::ical::{self as ic, set_param, set_value};
use super::itip;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use rp_ical::{Component, IcalObject};

/// Why a message was or was not applied: the stable codes of section 6.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    New,
    Unverified,
    Outdated,
    UnknownEvent,
    UnknownInstance,
    NotAttendee,
    NotOrganizer,
    Loop,
    Unsupported,
    Unparsable,
}

impl Outcome {
    pub fn code(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::New => "new",
            Self::Unverified => "unverified",
            Self::Outdated => "outdated",
            Self::UnknownEvent => "unknownEvent",
            Self::UnknownInstance => "unknownInstance",
            Self::NotAttendee => "notAttendee",
            Self::NotOrganizer => "notOrganizer",
            Self::Loop => "loop",
            Self::Unsupported => "unsupported",
            Self::Unparsable => "unparsable",
        }
    }
}

/// What to do with the recipient's copy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// Store a new object (the UID was not in the account).
    Create(IcalObject),
    /// Replace the copy with this.
    Replace(IcalObject),
    /// Leave the copy as it is.
    Nothing,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Applied {
    pub outcome: Outcome,
    pub change: Change,
}

fn nothing(outcome: Outcome) -> Applied {
    Applied {
        outcome,
        change: Change::Nothing,
    }
}

fn applied(existing: &IcalObject, result: IcalObject) -> Applied {
    Applied {
        outcome: Outcome::Applied,
        change: if result == *existing {
            Change::Nothing
        } else {
            Change::Replace(result)
        },
    }
}

/// A message is newer than the stored component when its SEQUENCE is
/// greater, or equal with a DTSTAMP not older (RFC 5546 §2.1.5).
pub fn newer(message: &Component, stored: &Component) -> bool {
    let (m, s) = (ic::sequence(message), ic::sequence(stored));
    m > s || (m == s && ic::dtstamp(message).unwrap_or(0) >= ic::dtstamp(stored).unwrap_or(0))
}

/// Applies `message` to `existing` (the recipient's copy with that UID,
/// if any) for the account with `mine` addresses.
pub fn apply(message: &IcalObject, existing: Option<&IcalObject>, mine: &[String]) -> Applied {
    match message.method().map(str::to_ascii_uppercase).as_deref() {
        Some("REQUEST") => request(message, existing, mine),
        Some("CANCEL") => cancel(message, existing, mine),
        Some("REPLY") => reply(message, existing, mine),
        _ => nothing(Outcome::Unsupported),
    }
}

/// The message as a stored object: without METHOD.
pub fn without_method(message: &IcalObject) -> IcalObject {
    let mut out = message.clone();
    out.root.lines.retain(|line| line.name != "METHOD");
    out
}

fn is_organizer(object: &IcalObject, mine: &[String]) -> bool {
    ic::object_organizer(object).is_some_and(|organizer| mine.contains(&organizer))
}

/// The component of `object` for the instance `local` (master-local).
fn find_instance(object: &IcalObject, local: DateTime) -> Option<&Component> {
    object
        .overrides()
        .find(|event| ic::recurrence_local(object, event) == Some(local))
}

/// A message component's RECURRENCE-ID as wall clock time in the zone of
/// `target`'s master.
fn message_instance(
    message: &IcalObject,
    event: &Component,
    target: &IcalObject,
) -> Option<DateTime> {
    let line = ic::prop(event, "RECURRENCE-ID")?;
    let zone = ic::master_zone(target, &TimeZone::UTC);
    ic::local_in(message, line, &zone)
}

/// Copies what belongs to the attendee from their old component.
fn keep_own(new: &mut Component, old: &Component, mine: &[String], keep_partstat: bool) {
    new.children.retain(|child| child.name != "VALARM");
    new.children.extend(
        old.children
            .iter()
            .filter(|child| child.name == "VALARM")
            .cloned(),
    );
    ic::remove_props(new, "TRANSP");
    if let Some(transp) = ic::prop(old, "TRANSP") {
        new.lines.push(transp.clone());
    }
    if keep_partstat && let Some(before) = ic::my_attendee(old, mine) {
        let (address, partstat) = (ic::address(before), ic::partstat(before));
        if let Some(line) = address.and_then(|a| ic::attendee_mut(new, &a)) {
            set_param(line, "PARTSTAT", &partstat);
            if partstat != "NEEDS-ACTION" {
                ic::remove_param(line, "RSVP");
            }
        }
    }
}

fn counterpart<'a>(
    object: &'a IcalObject,
    event: &Component,
    source: &IcalObject,
) -> Option<&'a Component> {
    match message_instance(source, event, object) {
        Some(local) => find_instance(object, local),
        None if ic::prop(event, "RECURRENCE-ID").is_none() => object.master(),
        None => None,
    }
}

fn request(message: &IcalObject, existing: Option<&IcalObject>, mine: &[String]) -> Applied {
    let incoming = without_method(message);
    let Some(existing) = existing else {
        return Applied {
            outcome: Outcome::Applied,
            change: Change::Create(incoming),
        };
    };
    if is_organizer(existing, mine) {
        return nothing(Outcome::Loop);
    }
    if let Some(master) = incoming.master() {
        let stored = existing.master().or_else(|| ic::events(existing).next());
        if stored.is_some_and(|stored| !newer(master, stored)) {
            return nothing(Outcome::Outdated);
        }
        let mut result = incoming.clone();
        let grew = stored.is_some_and(|stored| ic::sequence(master) > ic::sequence(stored));
        for event in ic::events_mut(&mut result) {
            let old = counterpart(existing, event, &incoming).cloned();
            if let Some(old) = old {
                keep_own(event, &old, mine, !grew);
            }
        }
        // The attendee's own per-instance answers survive an update that
        // did not move anything.
        if !grew {
            let extra: Vec<Component> = existing
                .overrides()
                .filter(|old| {
                    let local = ic::recurrence_local(existing, old);
                    !result
                        .overrides()
                        .any(|new| ic::recurrence_local(&result, new) == local)
                })
                .cloned()
                .collect();
            result.root.children.extend(extra);
        }
        return applied(existing, result);
    }
    // Only some instances.
    let mut result = existing.clone();
    let mut any = false;
    for event in incoming.overrides() {
        let Some(local) = message_instance(&incoming, event, existing) else {
            continue;
        };
        let mut new = event.clone();
        if let Some(old) = find_instance(existing, local) {
            if !newer(event, old) {
                continue;
            }
            let grew = ic::sequence(event) > ic::sequence(old);
            keep_own(&mut new, old, mine, !grew);
            result.root.children.retain(|child| {
                child.name != "VEVENT" || ic::recurrence_local(existing, child) != Some(local)
            });
        }
        result.root.children.push(new);
        any = true;
    }
    if !any {
        return nothing(Outcome::Outdated);
    }
    applied(existing, result)
}

fn cancel(message: &IcalObject, existing: Option<&IcalObject>, mine: &[String]) -> Applied {
    let Some(existing) = existing else {
        return nothing(Outcome::UnknownEvent);
    };
    if is_organizer(existing, mine) {
        return nothing(Outcome::Loop);
    }
    let mut result = existing.clone();
    let mut any = false;
    for event in ic::events(message) {
        match message_instance(message, event, existing) {
            None => {
                let stored = existing.master().or_else(|| ic::events(existing).next());
                if stored.is_some_and(|stored| !newer(event, stored)) {
                    continue;
                }
                let sequence = ic::sequence(event);
                for component in ic::events_mut(&mut result) {
                    set_value(component, "STATUS", "CANCELLED");
                    if ic::sequence(component) < sequence {
                        set_value(component, "SEQUENCE", sequence.to_string());
                    }
                }
                any = true;
            }
            Some(local) => {
                if result.master().is_some() {
                    let exdate = ic::like_master_start(&result, "EXDATE", local);
                    let already = result
                        .master()
                        .is_some_and(|m| ic::props(m, "EXDATE").any(|l| *l == exdate));
                    result.root.children.retain(|child| {
                        child.name != "VEVENT"
                            || ic::prop(child, "RECURRENCE-ID").is_none()
                            || ic::recurrence_local(existing, child) != Some(local)
                    });
                    if let Some(master) =
                        ic::events_mut(&mut result).find(|e| ic::prop(e, "RECURRENCE-ID").is_none())
                        && !already
                    {
                        master.lines.push(exdate);
                    }
                    any = true;
                } else {
                    for component in ic::events_mut(&mut result) {
                        if ic::recurrence_local(existing, component) == Some(local) {
                            set_value(component, "STATUS", "CANCELLED");
                            any = true;
                        }
                    }
                }
            }
        }
    }
    if !any {
        return nothing(Outcome::Outdated);
    }
    applied(existing, result)
}

/// The replying attendee of a REPLY: its single ATTENDEE.
pub fn replier(message: &IcalObject) -> Option<(String, String)> {
    let event = ic::events(message).next()?;
    let line = ic::prop(event, "ATTENDEE")?;
    Some((ic::address(line)?, ic::partstat(line)))
}

fn reply(message: &IcalObject, existing: Option<&IcalObject>, mine: &[String]) -> Applied {
    let Some(existing) = existing else {
        return nothing(Outcome::UnknownEvent);
    };
    if !is_organizer(existing, mine) {
        return nothing(Outcome::NotOrganizer);
    }
    let Some(event) = ic::events(message).next() else {
        return nothing(Outcome::Unparsable);
    };
    let Some((address, partstat)) = replier(message) else {
        return nothing(Outcome::Unparsable);
    };
    let stamp = ic::prop_value(event, "DTSTAMP").map(str::to_owned);
    let stamp_seconds = ic::dtstamp(event);
    let mut result = existing.clone();
    // The components the reply is about.
    let targets: Vec<Option<DateTime>> = match ic::prop(event, "RECURRENCE-ID") {
        Some(_) => {
            let Some(local) = message_instance(message, event, existing) else {
                return nothing(Outcome::UnknownInstance);
            };
            if !rp_ical::recur::is_instance(existing, &local) {
                return nothing(Outcome::UnknownInstance);
            }
            if find_instance(existing, local).is_none() {
                let Some(instance) = itip::instance_of(existing, local) else {
                    return nothing(Outcome::UnknownInstance);
                };
                if ic::attendee(&instance, &address).is_none() {
                    return nothing(Outcome::NotAttendee);
                }
                result.root.children.push(instance);
            }
            vec![Some(local)]
        }
        None => {
            let mut all = vec![None];
            all.extend(
                existing
                    .overrides()
                    .filter(|o| ic::attendee(o, &address).is_some())
                    .map(|o| ic::recurrence_local(existing, o)),
            );
            all
        }
    };
    let master_present = existing.master().is_some();
    let mut touched = false;
    for target in targets {
        // Find the component by its master-local RECURRENCE-ID.
        let at = result.root.children.iter().position(|child| {
            child.name == "VEVENT"
                && match target {
                    None => ic::prop(child, "RECURRENCE-ID").is_none(),
                    Some(local) => ic::recurrence_local(existing, child) == Some(local),
                }
        });
        let Some(at) = at else {
            if target.is_none() && !master_present {
                continue;
            }
            return nothing(Outcome::UnknownInstance);
        };
        let component = &mut result.root.children[at];
        if ic::sequence(event) < ic::sequence(component) {
            return nothing(Outcome::Outdated);
        }
        let Some(line) = ic::attendee_mut(component, &address) else {
            return nothing(Outcome::NotAttendee);
        };
        let recorded = ic::param(line, "X-RUSTPOST-REPLY-DTSTAMP").and_then(ic::utc_seconds);
        if let (Some(recorded), Some(stamp)) = (recorded, stamp_seconds)
            && stamp < recorded
        {
            return nothing(Outcome::Outdated);
        }
        set_param(line, "PARTSTAT", &partstat);
        ic::remove_param(line, "RSVP");
        set_param(line, "SCHEDULE-STATUS", "2.0");
        if let Some(stamp) = &stamp {
            set_param(line, "X-RUSTPOST-REPLY-DTSTAMP", stamp);
        }
        touched = true;
    }
    if !touched {
        return nothing(Outcome::NotAttendee);
    }
    applied(existing, result)
}
