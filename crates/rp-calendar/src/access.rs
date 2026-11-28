//! Permissions (docs/calendar.md 3.3): one function decides, and every
//! operation calls it. Also what a sharee sees of an object.

use crate::{Access, CalendarError, IcalObject, Refusal, Result};
use rp_ical::{Component, value};

/// What an operation wants to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    /// See the calendar, list and read its objects, ask its free/busy.
    Read,
    /// Create, change, move or delete an object. `scheduling`: the old or
    /// new version has attendees; `private`: the old or new version is
    /// `CLASS:PRIVATE` or `CONFIDENTIAL`.
    WriteObject { scheduling: bool, private: bool },
    /// Name, colour, order, visibility: the owner's own values or the
    /// sharee's copy.
    ChangeOwnView,
    /// Description, time zone, availability; delete; share.
    ManageCalendar,
}

/// The decision. `None` is someone the calendar was not shared with: they
/// get "not found", so ids and slugs do not leak.
pub fn check(access: Option<Access>, operation: Operation) -> Result<()> {
    let Some(access) = access else {
        return Err(CalendarError::NotFound);
    };
    match (access, operation) {
        (Access::Owner, _) => Ok(()),
        (_, Operation::Read | Operation::ChangeOwnView) => Ok(()),
        (Access::Read, _) => Err(CalendarError::Forbidden),
        (Access::Write, Operation::ManageCalendar) => Err(CalendarError::Forbidden),
        (
            Access::Write,
            Operation::WriteObject {
                scheduling: true, ..
            },
        ) => Err(CalendarError::Refused(
            Refusal::ScheduledEventInSharedCalendar,
        )),
        (Access::Write, Operation::WriteObject { private: true, .. }) => {
            Err(CalendarError::Refused(Refusal::PrivateEvent))
        }
        (Access::Write, Operation::WriteObject { .. }) => Ok(()),
    }
}

/// Some VEVENT is `CLASS:PRIVATE` or `CONFIDENTIAL`.
pub fn is_private(object: &IcalObject) -> bool {
    object.root.children_named("VEVENT").any(|event| {
        event.value("CLASS").is_some_and(|class| {
            class.trim().eq_ignore_ascii_case("PRIVATE")
                || class.trim().eq_ignore_ascii_case("CONFIDENTIAL")
        })
    })
}

/// What a sharee keeps of a private event's components.
const REDACTED_KEEP: [&str; 12] = [
    "UID",
    "DTSTAMP",
    "DTSTART",
    "DTEND",
    "DURATION",
    "RRULE",
    "RDATE",
    "EXDATE",
    "RECURRENCE-ID",
    "TRANSP",
    "STATUS",
    "CLASS",
];

/// The object as a sharee reads it: no alarms (they belong to the owner),
/// and for a private event only the times (section 3.3).
pub fn for_sharee(object: &IcalObject) -> IcalObject {
    let private = is_private(object);
    let mut object = object.clone();
    for event in object.events_mut() {
        event.children.retain(|c| !c.is("VALARM"));
        if private {
            event
                .lines
                .retain(|line| REDACTED_KEEP.contains(&line.name.as_str()));
            event.children.clear();
        }
    }
    object
}

/// The key that matches a component across versions: its RECURRENCE-ID
/// value, or `None` for the master.
fn component_key(event: &Component) -> Option<String> {
    event.recurrence_id().map(|line| {
        value::DateOrDateTime::from_line(line)
            .map(|v| v.local().to_string())
            .unwrap_or_else(|| line.value.clone())
    })
}

/// A sharee's write: alarms they sent are dropped and the owner's alarms
/// of the same components are kept.
pub fn keep_owner_alarms(new: &mut IcalObject, old: Option<&IcalObject>) {
    for event in new.events_mut() {
        event.children.retain(|c| !c.is("VALARM"));
        let key = component_key(event);
        let alarms: Vec<Component> = old
            .into_iter()
            .flat_map(|old| old.root.children_named("VEVENT"))
            .filter(|o| component_key(o) == key)
            .flat_map(|o| o.children_named("VALARM").cloned())
            .collect();
        event.children.extend(alarms);
    }
}

/// Every ATTENDEE count fits the limit.
pub(crate) fn attendees_within(object: &IcalObject, limit: usize) -> bool {
    object
        .root
        .children_named("VEVENT")
        .all(|e| e.props("ATTENDEE").count() <= limit)
}
