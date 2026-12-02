//! Scheduling tests: the planner tables of sections 6.2 and 6.3, `apply`
//! (section 6.4), and a run through the core, the outbox worker and the
//! iMIP worker on a real database.

use rp_ical::jiff;

use super::apply::{self, Change, Outcome};
use super::ical as ic;
use super::planner::SchedulingPlanner;
use crate::{Account, ObjectChange, Plan, Planner, Refusal};
use rp_core::{AccountId, OrgId};
use rp_ical::IcalObject;

const ANA: &str = "ana@example.org";
const BOB: &str = "bob@example.org";
const CARL: &str = "carl@partner.test";
const NOW: i64 = 1_790_000_000; // 2026-09-21

fn parse(text: &str) -> IcalObject {
    rp_ical::parse(text, &rp_ical::Limits::STORED).unwrap()
}

/// An event on 2037-12-01 10:00 Madrid organized by Ana, with `lines`
/// added to the VEVENT and `extra` components after it.
fn event(lines: &str, extra: &str) -> IcalObject {
    let text = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n\
         BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20371101T000000Z\r\n\
         DTSTART;TZID=Europe/Madrid:20371201T100000\r\n\
         DTEND;TZID=Europe/Madrid:20371201T110000\r\n\
         SUMMARY:Planning\r\nORGANIZER;CN=Ana:mailto:{ANA}\r\n\
         {lines}END:VEVENT\r\n{extra}END:VCALENDAR\r\n"
    );
    parse(&text)
}

const ATTENDEES: &str = "ATTENDEE;CN=Ana;PARTSTAT=ACCEPTED:mailto:ana@example.org\r\n\
    ATTENDEE;CN=Bob;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:bob@example.org\r\n\
    ATTENDEE;CN=Carl;PARTSTAT=ACCEPTED:mailto:carl@partner.test\r\n";

fn account(login: &str) -> Account {
    Account {
        id: AccountId(uuid::Uuid::now_v7()),
        org_id: OrgId(uuid::Uuid::now_v7()),
        login: login.into(),
        display_name: login.into(),
    }
}

fn plan(owner: &str, old: Option<&IcalObject>, new: Option<&IcalObject>) -> Result<Plan, Refusal> {
    plan_with(owner, old, new, true)
}

fn plan_with(
    owner: &str,
    old: Option<&IcalObject>,
    new: Option<&IcalObject>,
    schedule_reply: bool,
) -> Result<Plan, Refusal> {
    let owner_account = account(owner);
    let addresses = vec![owner.to_owned()];
    let local = vec![ANA.to_owned(), BOB.to_owned()];
    SchedulingPlanner.plan(&ObjectChange {
        owner: &owner_account,
        owner_addresses: &addresses,
        local_attendees: &local,
        old,
        new,
        schedule_reply,
        now: NOW,
    })
}

/// `(method, recipient)` of each message, sorted.
fn sent(plan: &Plan) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = plan
        .messages
        .iter()
        .map(|m| (m.method.clone(), m.recipient.clone()))
        .collect();
    out.sort();
    out
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = list
        .iter()
        .map(|(m, r)| (m.to_string(), r.to_string()))
        .collect();
    out.sort();
    out
}

fn stored(plan: &Plan, new: &IcalObject) -> IcalObject {
    plan.rewritten.clone().unwrap_or_else(|| new.clone())
}

fn partstat_of(object: &IcalObject, address: &str) -> String {
    ic::partstat(ic::attendee(object.master().unwrap(), address).unwrap())
}

fn param_of(object: &IcalObject, address: &str, name: &str) -> Option<String> {
    ic::param(
        ic::attendee(object.master().unwrap(), address).unwrap(),
        name,
    )
    .map(str::to_owned)
}

fn itip(plan: &Plan, recipient: &str) -> IcalObject {
    let message = plan
        .messages
        .iter()
        .find(|m| m.recipient == recipient)
        .unwrap();
    parse(&message.itip)
}

// --- Section 6.2: organizer flows ----------------------------------------

#[test]
fn creating_an_event_with_attendees_invites_them() {
    let new = event(ATTENDEES, "");
    let plan = plan(ANA, None, Some(&new)).unwrap();
    assert_eq!(sent(&plan), pairs(&[("REQUEST", BOB), ("REQUEST", CARL)]));
    let out = stored(&plan, &new);
    assert_eq!(
        param_of(&out, BOB, "SCHEDULE-STATUS").as_deref(),
        Some("1.2")
    );
    assert_eq!(
        param_of(&out, CARL, "SCHEDULE-STATUS").as_deref(),
        Some("1.1")
    );
    assert_eq!(param_of(&out, ANA, "SCHEDULE-STATUS"), None);
    // The iTIP content of section 6.2.
    let request = itip(&plan, BOB);
    assert_eq!(request.method(), Some("REQUEST"));
    let vevent = request.master().unwrap();
    assert_eq!(ic::prop_value(vevent, "SEQUENCE"), Some("0"));
    assert_eq!(ic::text(vevent, "SUMMARY").as_deref(), Some("Planning"));
    assert_eq!(ic::props(vevent, "ATTENDEE").count(), 3);
    let bob = ic::attendee(vevent, BOB).unwrap();
    assert_eq!(ic::param(bob, "RSVP"), Some("TRUE"));
    assert!(bob.params.iter().all(|p| !p.name.starts_with("SCHEDULE-")));
    assert!(request.root.children.iter().any(|c| c.name == "VTIMEZONE"));
    assert!(
        plan.messages
            .iter()
            .all(|m| m.sender == ANA && m.send_email)
    );
}

#[test]
fn moving_an_event_raises_the_sequence_and_asks_everyone_again() {
    let old = event(ATTENDEES, "");
    let mut new = old.clone();
    for line in &mut new.root.children[0].lines {
        if line.name == "DTSTART" {
            line.value = "20371201T120000".into();
        }
        if line.name == "DTEND" {
            line.value = "20371201T130000".into();
        }
    }
    let plan = plan(ANA, Some(&old), Some(&new)).unwrap();
    assert_eq!(sent(&plan), pairs(&[("REQUEST", BOB), ("REQUEST", CARL)]));
    let out = stored(&plan, &new);
    assert_eq!(ic::sequence(out.master().unwrap()), 1);
    assert_eq!(partstat_of(&out, CARL), "NEEDS-ACTION");
    assert_eq!(partstat_of(&out, ANA), "ACCEPTED", "not the organizer's");
    assert_eq!(ic::sequence(itip(&plan, CARL).master().unwrap()), 1);
}

#[test]
fn the_clients_own_higher_sequence_wins() {
    let old = event(&format!("SEQUENCE:2\r\n{ATTENDEES}"), "");
    let mut new = event(&format!("SEQUENCE:7\r\n{ATTENDEES}"), "");
    ic::set_value(&mut new.root.children[0], "DTSTART", "20371202T100000");
    ic::set_value(&mut new.root.children[0], "DTEND", "20371202T110000");
    let plan = plan(ANA, Some(&old), Some(&new)).unwrap();
    assert_eq!(ic::sequence(stored(&plan, &new).master().unwrap()), 7);
}

#[test]
fn a_new_title_is_sent_with_the_same_sequence() {
    let old = event(ATTENDEES, "");
    let mut new = old.clone();
    ic::set_value(&mut new.root.children[0], "SUMMARY", "Planning v2");
    let plan = plan(ANA, Some(&old), Some(&new)).unwrap();
    assert_eq!(sent(&plan), pairs(&[("REQUEST", BOB), ("REQUEST", CARL)]));
    let out = stored(&plan, &new);
    assert_eq!(ic::sequence(out.master().unwrap()), 0);
    assert_eq!(partstat_of(&out, CARL), "ACCEPTED", "answers stand");
    assert_eq!(
        ic::prop_value(out.master().unwrap(), "DTSTAMP"),
        Some(ic::utc_value(NOW).as_str())
    );
}

#[test]
fn alarms_transparency_class_and_x_properties_send_nothing() {
    let old = event(ATTENDEES, "");
    let new = event(
        &format!(
            "{ATTENDEES}TRANSP:TRANSPARENT\r\nCLASS:PRIVATE\r\nX-APPLE-TRAVEL:1\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\n"
        ),
        "",
    );
    let plan = plan(ANA, Some(&old), Some(&new)).unwrap();
    assert!(plan.messages.is_empty(), "{:?}", sent(&plan));
    assert_eq!(plan.rewritten, None);
}

#[test]
fn adding_and_removing_attendees() {
    let old = event(ATTENDEES, "");
    let new = event(
        "ATTENDEE;CN=Ana;PARTSTAT=ACCEPTED:mailto:ana@example.org\r\n\
         ATTENDEE;CN=Bob;PARTSTAT=NEEDS-ACTION:mailto:bob@example.org\r\n\
         ATTENDEE;CN=Dan:mailto:dan@partner.test\r\n",
        "",
    );
    let plan = plan(ANA, Some(&old), Some(&new)).unwrap();
    assert_eq!(
        sent(&plan),
        pairs(&[("CANCEL", CARL), ("REQUEST", "dan@partner.test")])
    );
    let cancel = itip(&plan, CARL);
    assert_eq!(cancel.method(), Some("CANCEL"));
    assert_eq!(
        ic::prop_value(cancel.master().unwrap(), "STATUS"),
        Some("CANCELLED")
    );
}

#[test]
fn excluding_an_instance_cancels_it_for_everyone() {
    let rule = format!("RRULE:FREQ=WEEKLY;COUNT=5\r\n{ATTENDEES}");
    let old = event(&rule, "");
    let new = event(
        &format!("{rule}EXDATE;TZID=Europe/Madrid:20371208T100000\r\n"),
        "",
    );
    let plan = plan(ANA, Some(&old), Some(&new)).unwrap();
    assert_eq!(sent(&plan), pairs(&[("CANCEL", BOB), ("CANCEL", CARL)]));
    assert_eq!(ic::sequence(stored(&plan, &new).master().unwrap()), 1);
    let cancel = itip(&plan, BOB);
    let instance = ic::events(&cancel).next().unwrap();
    let rid = ic::prop(instance, "RECURRENCE-ID").unwrap();
    assert_eq!(rid.value, "20371208T100000");
    assert_eq!(rid.param("TZID"), Some("Europe/Madrid"));
}

#[test]
fn deleting_or_cancelling_cancels_for_everyone() {
    let old = event(ATTENDEES, "");
    let plan_delete = plan(ANA, Some(&old), None).unwrap();
    assert_eq!(
        sent(&plan_delete),
        pairs(&[("CANCEL", BOB), ("CANCEL", CARL)])
    );
    assert_eq!(ic::sequence(itip(&plan_delete, BOB).master().unwrap()), 1);

    let cancelled = event(&format!("STATUS:CANCELLED\r\n{ATTENDEES}"), "");
    let plan_cancel = plan(ANA, Some(&old), Some(&cancelled)).unwrap();
    assert_eq!(
        sent(&plan_cancel),
        pairs(&[("CANCEL", BOB), ("CANCEL", CARL)])
    );
    let out = stored(&plan_cancel, &cancelled);
    assert_eq!(partstat_of(&out, CARL), "ACCEPTED", "no reset on CANCELLED");
    // Deleting what was already cancelled sends nothing more.
    let plan_again = plan(ANA, Some(&cancelled), None).unwrap();
    assert!(plan_again.messages.is_empty());
}

#[test]
fn schedule_agent_client_and_bad_addresses_are_left_alone() {
    let new = event(
        "ATTENDEE;SCHEDULE-AGENT=CLIENT:mailto:bob@example.org\r\n\
         ATTENDEE:mailto:not an address@x\r\n\
         ATTENDEE:mailto:carl@partner.test\r\n",
        "",
    );
    let plan = plan(ANA, None, Some(&new)).unwrap();
    assert_eq!(sent(&plan), pairs(&[("REQUEST", CARL)]));
    let out = stored(&plan, &new);
    assert_eq!(param_of(&out, BOB, "SCHEDULE-STATUS"), None);
    assert_eq!(
        param_of(&out, "not an address@x", "SCHEDULE-STATUS").as_deref(),
        Some("3.7")
    );
}

#[test]
fn past_events_update_calendars_without_email() {
    let new = parse(&format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nBEGIN:VEVENT\r\nUID:u1\r\n\
         DTSTAMP:20200101T000000Z\r\nDTSTART:20200101T100000Z\r\nDTEND:20200101T110000Z\r\n\
         ORGANIZER:mailto:{ANA}\r\n{ATTENDEES}END:VEVENT\r\nEND:VCALENDAR\r\n"
    ));
    let plan = plan(ANA, None, Some(&new)).unwrap();
    assert_eq!(plan.messages.len(), 2);
    assert!(plan.messages.iter().all(|m| !m.send_email));
}

#[test]
fn an_attendee_removed_from_one_instance_gets_a_cancel_for_it() {
    let rule = format!("RRULE:FREQ=WEEKLY;COUNT=5\r\n{ATTENDEES}");
    let override_with = |attendees: &str| {
        format!(
            "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20371101T000000Z\r\n\
             RECURRENCE-ID;TZID=Europe/Madrid:20371208T100000\r\n\
             DTSTART;TZID=Europe/Madrid:20371208T100000\r\n\
             DTEND;TZID=Europe/Madrid:20371208T110000\r\nSUMMARY:Planning\r\n\
             ORGANIZER:mailto:{ANA}\r\n{attendees}END:VEVENT\r\n"
        )
    };
    let old = event(&rule, &override_with(ATTENDEES));
    let new = event(
        &rule,
        &override_with(
            "ATTENDEE;PARTSTAT=ACCEPTED:mailto:ana@example.org\r\n\
             ATTENDEE:mailto:bob@example.org\r\n",
        ),
    );
    let plan = plan(ANA, Some(&old), Some(&new)).unwrap();
    assert_eq!(sent(&plan), pairs(&[("CANCEL", CARL)]));
    let cancel = itip(&plan, CARL);
    let instance = ic::events(&cancel).next().unwrap();
    assert_eq!(
        ic::prop_value(instance, "RECURRENCE-ID"),
        Some("20371208T100000")
    );
}

#[test]
fn a_request_carries_only_the_instances_an_attendee_is_in() {
    let master = "ATTENDEE;PARTSTAT=ACCEPTED:mailto:ana@example.org\r\n\
        ATTENDEE:mailto:bob@example.org\r\nRRULE:FREQ=WEEKLY;COUNT=3\r\n";
    let extra = format!(
        "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20371101T000000Z\r\n\
         RECURRENCE-ID;TZID=Europe/Madrid:20371208T100000\r\n\
         DTSTART;TZID=Europe/Madrid:20371208T100000\r\n\
         DTEND;TZID=Europe/Madrid:20371208T110000\r\nORGANIZER:mailto:{ANA}\r\n\
         ATTENDEE:mailto:bob@example.org\r\nATTENDEE:mailto:carl@partner.test\r\n\
         END:VEVENT\r\n"
    );
    let new = event(master, &extra);
    let plan = plan(ANA, None, Some(&new)).unwrap();
    assert_eq!(sent(&plan), pairs(&[("REQUEST", BOB), ("REQUEST", CARL)]));
    let carl = itip(&plan, CARL);
    assert!(carl.master().is_none(), "only the override");
    assert_eq!(carl.overrides().count(), 1);
    let bob = itip(&plan, BOB);
    assert!(bob.master().is_some() && bob.overrides().count() == 1);
}

// --- Section 6.3: attendee flows -----------------------------------------

#[test]
fn an_attendee_answering_replies_to_the_organizer() {
    let old = event(ATTENDEES, "");
    let new = event(
        &ATTENDEES.replace("PARTSTAT=NEEDS-ACTION;RSVP=TRUE", "PARTSTAT=ACCEPTED"),
        "",
    );
    let plan = plan(BOB, Some(&old), Some(&new)).unwrap();
    assert_eq!(sent(&plan), pairs(&[("REPLY", ANA)]));
    assert!(!plan.schedule_changed, "per-attendee data only");
    let reply = itip(&plan, ANA);
    let vevent = reply.master().unwrap();
    assert_eq!(ic::props(vevent, "ATTENDEE").count(), 1);
    assert_eq!(ic::partstat(ic::attendee(vevent, BOB).unwrap()), "ACCEPTED");
    assert_eq!(plan.messages[0].sender, BOB);
    for name in [
        "UID",
        "DTSTAMP",
        "SEQUENCE",
        "ORGANIZER",
        "DTSTART",
        "DTEND",
        "SUMMARY",
    ] {
        assert!(ic::prop(vevent, name).is_some(), "{name}");
    }
}

#[test]
fn an_attendee_deleting_their_copy_declines() {
    let old = event(ATTENDEES, "");
    let plan_delete = plan(BOB, Some(&old), None).unwrap();
    assert_eq!(sent(&plan_delete), pairs(&[("REPLY", ANA)]));
    let reply = itip(&plan_delete, ANA);
    assert_eq!(
        ic::partstat(ic::attendee(reply.master().unwrap(), BOB).unwrap()),
        "DECLINED"
    );
    // Not with Schedule-Reply: F, not when already declined or cancelled.
    assert!(
        plan_with(BOB, Some(&old), None, false)
            .unwrap()
            .messages
            .is_empty()
    );
    let declined = event(
        &ATTENDEES.replace("PARTSTAT=NEEDS-ACTION;RSVP=TRUE", "PARTSTAT=DECLINED"),
        "",
    );
    assert!(
        plan(BOB, Some(&declined), None)
            .unwrap()
            .messages
            .is_empty()
    );
    let cancelled = event(&format!("STATUS:CANCELLED\r\n{ATTENDEES}"), "");
    assert!(
        plan(BOB, Some(&cancelled), None)
            .unwrap()
            .messages
            .is_empty()
    );
}

#[test]
fn an_attendee_may_change_alarms_and_transparency_but_nothing_else() {
    let old = event(ATTENDEES, "");
    let own = event(
        &format!(
            "{ATTENDEES}TRANSP:TRANSPARENT\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT5M\r\nEND:VALARM\r\n"
        ),
        "",
    );
    let plan_own = plan(BOB, Some(&old), Some(&own)).unwrap();
    assert!(plan_own.messages.is_empty());
    assert!(!plan_own.schedule_changed);

    let mut moved = old.clone();
    ic::set_value(&mut moved.root.children[0], "DTSTART", "20371201T090000");
    assert_eq!(
        plan(BOB, Some(&old), Some(&moved)).unwrap_err(),
        Refusal::NotOrganizerChange
    );
    let others = event(
        &ATTENDEES.replace("CN=Carl;PARTSTAT=ACCEPTED", "CN=Carl;PARTSTAT=DECLINED"),
        "",
    );
    assert_eq!(
        plan(BOB, Some(&old), Some(&others)).unwrap_err(),
        Refusal::NotOrganizerChange
    );
}

#[test]
fn an_attendee_declining_one_instance_replies_for_it() {
    let rule = format!("RRULE:FREQ=WEEKLY;COUNT=5\r\n{ATTENDEES}");
    let old = event(&rule, "");
    let declined = ATTENDEES.replace("PARTSTAT=NEEDS-ACTION;RSVP=TRUE", "PARTSTAT=DECLINED");
    let new = event(
        &rule,
        &format!(
            "BEGIN:VEVENT\r\nUID:u1\r\nDTSTAMP:20371101T000000Z\r\n\
             RECURRENCE-ID;TZID=Europe/Madrid:20371208T100000\r\n\
             DTSTART;TZID=Europe/Madrid:20371208T100000\r\n\
             DTEND;TZID=Europe/Madrid:20371208T110000\r\nSUMMARY:Planning\r\n\
             ORGANIZER;CN=Ana:mailto:{ANA}\r\n{declined}END:VEVENT\r\n"
        ),
    );
    let plan = plan(BOB, Some(&old), Some(&new)).unwrap();
    assert_eq!(sent(&plan), pairs(&[("REPLY", ANA)]));
    let reply = itip(&plan, ANA);
    let vevent = ic::events(&reply).next().unwrap();
    assert_eq!(
        ic::prop_value(vevent, "RECURRENCE-ID"),
        Some("20371208T100000")
    );
}

// --- Section 6.4: apply ---------------------------------------------------

fn mine(address: &str) -> Vec<String> {
    vec![address.to_owned()]
}

fn request_from(object: &IcalObject) -> IcalObject {
    super::itip::request(object, NOW)
}

#[test]
fn a_request_creates_the_copy_and_updates_keep_the_attendees_own() {
    let organizer = event(&format!("SEQUENCE:0\r\n{ATTENDEES}"), "");
    let first = request_from(&organizer);
    let created = apply::apply(&first, None, &mine(BOB));
    let Change::Create(copy) = created.change else {
        panic!("{created:?}")
    };
    assert_eq!(copy.method(), None);
    assert_eq!(partstat_of(&copy, BOB), "NEEDS-ACTION");

    // Bob accepts and adds an alarm.
    let mut answered = copy.clone();
    for event in ic::events_mut(&mut answered) {
        ic::set_param(
            ic::attendee_mut(event, BOB).unwrap(),
            "PARTSTAT",
            "ACCEPTED",
        );
        let mut alarm = rp_ical::Component::new("VALARM");
        alarm.push(ic::line("ACTION", "DISPLAY"));
        alarm.push(ic::line("TRIGGER", "-PT10M"));
        event.children.push(alarm);
    }

    // Same message again: idempotent.
    let again = apply::apply(&first, Some(&answered), &mine(BOB));
    assert_eq!(again.outcome, Outcome::Applied);
    if let Change::Replace(kept) = &again.change {
        assert_eq!(partstat_of(kept, BOB), "ACCEPTED");
    }

    // A new title at the same SEQUENCE keeps Bob's answer and alarm.
    let mut renamed = organizer.clone();
    ic::set_value(&mut renamed.root.children[0], "SUMMARY", "Renamed");
    let update = request_from(&renamed);
    let applied = apply::apply(&update, Some(&answered), &mine(BOB));
    let Change::Replace(result) = applied.change else {
        panic!("{applied:?}")
    };
    assert_eq!(
        ic::text(result.master().unwrap(), "SUMMARY").as_deref(),
        Some("Renamed")
    );
    assert_eq!(partstat_of(&result, BOB), "ACCEPTED");
    assert_eq!(
        result.master().unwrap().children.len(),
        1,
        "the alarm stays"
    );
    // Applying it twice changes nothing more.
    let twice = apply::apply(&update, Some(&result), &mine(BOB));
    assert_eq!(
        (twice.outcome, twice.change),
        (Outcome::Applied, Change::Nothing)
    );

    // A moved event (SEQUENCE grew) asks Bob again.
    let mut moved = organizer.clone();
    ic::set_value(&mut moved.root.children[0], "SEQUENCE", "1");
    let applied = apply::apply(&request_from(&moved), Some(&result), &mine(BOB));
    let Change::Replace(result) = applied.change else {
        panic!("{applied:?}")
    };
    assert_eq!(partstat_of(&result, BOB), "NEEDS-ACTION");

    // An older message is ignored.
    let old = apply::apply(&first, Some(&result), &mine(BOB));
    assert_eq!(old.outcome, Outcome::Outdated);
}

#[test]
fn a_request_for_an_organizers_own_event_is_a_loop() {
    let organizer = event(ATTENDEES, "");
    let applied = apply::apply(&request_from(&organizer), Some(&organizer), &mine(ANA));
    assert_eq!(applied.outcome, Outcome::Loop);
}

#[test]
fn cancels_mark_the_event_or_exclude_the_instance() {
    let rule = format!("SEQUENCE:0\r\nRRULE:FREQ=WEEKLY;COUNT=5\r\n{ATTENDEES}");
    let copy = apply::without_method(&request_from(&event(&rule, "")));
    let whole = super::itip::cancel(&copy, BOB, &[], 1, NOW);
    let applied = apply::apply(&whole, Some(&copy), &mine(BOB));
    let Change::Replace(result) = applied.change else {
        panic!("{applied:?}")
    };
    assert_eq!(
        ic::prop_value(result.master().unwrap(), "STATUS"),
        Some("CANCELLED")
    );

    let local = jiff::civil::date(2037, 12, 8).at(10, 0, 0, 0);
    let instance = super::itip::instance_of(&copy, local).unwrap();
    let one = super::itip::cancel(&copy, BOB, &[instance], 1, NOW);
    let applied = apply::apply(&one, Some(&copy), &mine(BOB));
    let Change::Replace(result) = applied.change else {
        panic!("{applied:?}")
    };
    let exdate = ic::prop(result.master().unwrap(), "EXDATE").unwrap();
    assert_eq!(exdate.value, "20371208T100000");
    assert!(!rp_ical::recur::is_instance(&result, &local));
    // Twice is once.
    let again = apply::apply(&one, Some(&result), &mine(BOB));
    assert_eq!(again.change, Change::Nothing);
    // Unknown events are ignored.
    assert_eq!(
        apply::apply(&one, None, &mine(BOB)).outcome,
        Outcome::UnknownEvent
    );
}

fn reply_of(
    attendee: &str,
    partstat: &str,
    sequence: i64,
    stamp: i64,
    rid: Option<&str>,
) -> IcalObject {
    let rid = rid
        .map(|value| format!("RECURRENCE-ID;TZID=Europe/Madrid:{value}\r\n"))
        .unwrap_or_default();
    parse(&format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\nMETHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:u1\r\n\
         DTSTAMP:{}\r\nSEQUENCE:{sequence}\r\nORGANIZER:mailto:{ANA}\r\n\
         ATTENDEE;PARTSTAT={partstat}:mailto:{attendee}\r\n{rid}END:VEVENT\r\nEND:VCALENDAR\r\n",
        ic::utc_value(stamp)
    ))
}

#[test]
fn replies_set_the_attendees_status_once_and_in_order() {
    let organizer = event(&format!("SEQUENCE:1\r\n{ATTENDEES}"), "");
    let accepted = reply_of(BOB, "ACCEPTED", 1, NOW, None);
    let applied = apply::apply(&accepted, Some(&organizer), &mine(ANA));
    let Change::Replace(result) = applied.change else {
        panic!("{applied:?}")
    };
    assert_eq!(partstat_of(&result, BOB), "ACCEPTED");
    assert_eq!(param_of(&result, BOB, "RSVP"), None);
    assert_eq!(
        param_of(&result, BOB, "SCHEDULE-STATUS").as_deref(),
        Some("2.0")
    );
    // Idempotent.
    let again = apply::apply(&accepted, Some(&result), &mine(ANA));
    assert_eq!(
        (again.outcome, again.change),
        (Outcome::Applied, Change::Nothing)
    );
    // An older reply (by DTSTAMP) does not undo a newer one.
    let older = reply_of(BOB, "DECLINED", 1, NOW - 60, None);
    assert_eq!(
        apply::apply(&older, Some(&result), &mine(ANA)).outcome,
        Outcome::Outdated
    );
    // A reply to an earlier version (lower SEQUENCE) is stale.
    let stale = reply_of(BOB, "DECLINED", 0, NOW + 60, None);
    assert_eq!(
        apply::apply(&stale, Some(&result), &mine(ANA)).outcome,
        Outcome::Outdated
    );
    // Party crashers are not added.
    let crasher = reply_of("eve@else.test", "ACCEPTED", 1, NOW, None);
    assert_eq!(
        apply::apply(&crasher, Some(&result), &mine(ANA)).outcome,
        Outcome::NotAttendee
    );
    // Only the organizer takes replies.
    assert_eq!(
        apply::apply(&accepted, Some(&organizer), &mine(BOB)).outcome,
        Outcome::NotOrganizer
    );
    assert_eq!(
        apply::apply(&accepted, None, &mine(ANA)).outcome,
        Outcome::UnknownEvent
    );
}

#[test]
fn a_reply_for_one_instance_creates_its_override() {
    let organizer = event(&format!("RRULE:FREQ=WEEKLY;COUNT=5\r\n{ATTENDEES}"), "");
    let reply = reply_of(CARL, "DECLINED", 0, NOW, Some("20371215T100000"));
    let applied = apply::apply(&reply, Some(&organizer), &mine(ANA));
    let Change::Replace(result) = applied.change else {
        panic!("{applied:?}")
    };
    assert_eq!(
        partstat_of(&result, CARL),
        "ACCEPTED",
        "the master is unchanged"
    );
    let instance = result.overrides().next().unwrap();
    assert_eq!(
        ic::prop_value(instance, "RECURRENCE-ID"),
        Some("20371215T100000")
    );
    assert_eq!(ic::prop_value(instance, "DTSTART"), Some("20371215T100000"));
    assert_eq!(ic::prop_value(instance, "DTEND"), Some("20371215T110000"));
    assert_eq!(
        ic::partstat(ic::attendee(instance, CARL).unwrap()),
        "DECLINED"
    );
    assert!(ic::prop(instance, "RRULE").is_none());
    // Not an instance of the rule.
    let wrong = reply_of(CARL, "DECLINED", 0, NOW, Some("20371216T100000"));
    assert_eq!(
        apply::apply(&wrong, Some(&organizer), &mine(ANA)).outcome,
        Outcome::UnknownInstance
    );
}

// --- Through the core and the workers -------------------------------------

mod live {
    use super::*;
    use crate::{Actor, Calendars, Config, PutOptions};
    use rp_blob::FsBlobStore;
    use rp_mail::Mail;
    use std::sync::Arc;

    struct Env {
        _dir: tempfile::TempDir,
        mail: Mail,
        calendars: Calendars,
        ana: Account,
        bob: Account,
    }

    async fn env() -> Env {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rp_store_postgres::testing::store().await);
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(store.clone(), Arc::new(blobs));
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let ana = mail
            .create_user(org, ANA, "Ana", rp_core::AccountId::generate().to_string())
            .await
            .unwrap();
        let bob = mail
            .create_user(org, BOB, "Bob", rp_core::AccountId::generate().to_string())
            .await
            .unwrap();
        let calendars = Calendars::new(store, mail.clone(), Config::default())
            .unwrap()
            .with_planner(Arc::new(SchedulingPlanner))
            .with_authserv_id("mail.example.org");
        Env {
            _dir: dir,
            mail,
            calendars,
            ana,
            bob,
        }
    }

    async fn default_calendar(env: &Env, account: &Account) -> i64 {
        let actor = Actor { account };
        env.calendars.calendars(&actor).await.unwrap()[0].id
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_invitation_reaches_the_local_attendee_and_the_answer_comes_back() {
        let env = env().await;
        let ana = Actor { account: &env.ana };
        let bob = Actor { account: &env.bob };
        let calendar = default_calendar(&env, &env.ana).await;
        let invitation = event(&format!("SEQUENCE:0\r\n{ATTENDEES}"), "");
        let put = env
            .calendars
            .put(
                &ana,
                env.ana.id,
                calendar,
                "u1.ics",
                invitation,
                PutOptions::default(),
            )
            .await
            .unwrap();
        assert!(put.rewritten, "SCHEDULE-STATUS was written");

        let handled = env.calendars.run_sched_outbox("test").await.unwrap();
        assert_eq!(handled, 2);
        let copy = env
            .calendars
            .object_by_uid(&bob, env.bob.id, "u1")
            .await
            .unwrap()
            .expect("Bob has the event");
        assert_eq!(partstat_of(&copy.ical, BOB), "NEEDS-ACTION");
        // Both got an email: Bob's local copy and Carl's for the queue.
        let inbox = env
            .mail
            .mailbox(env.bob.id, "INBOX")
            .await
            .unwrap()
            .unwrap();
        let queued = env
            .mail
            .claim_deliveries("t", i64::MAX / 2, i64::MAX / 2 + 1, 10)
            .await
            .unwrap();
        assert_eq!(queued.len(), 2, "one email per recipient");
        let _ = inbox;

        // Bob accepts in his calendar; Ana's copy follows at once.
        let mut answered = copy.ical.clone();
        for event in ic::events_mut(&mut answered) {
            ic::set_param(
                ic::attendee_mut(event, BOB).unwrap(),
                "PARTSTAT",
                "ACCEPTED",
            );
        }
        env.calendars
            .put(
                &bob,
                env.bob.id,
                copy.meta.calendar,
                &copy.meta.resource_name,
                answered,
                PutOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(env.calendars.run_sched_outbox("test").await.unwrap(), 1);
        let organizer = env
            .calendars
            .object_by_uid(&ana, env.ana.id, "u1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(partstat_of(&organizer.ical, BOB), "ACCEPTED");
        assert_eq!(
            param_of(&organizer.ical, BOB, "SCHEDULE-STATUS").as_deref(),
            Some("2.0")
        );

        // Free/busy sees Bob's accepted event.
        let busy = env
            .calendars
            .free_busy(&ana, BOB, 2_143_267_200, 2_143_353_600, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(busy.len(), 1);
        assert_eq!(busy[0].busy, rp_ical::freebusy::Busy::Confirmed);
        assert!(
            env.calendars
                .free_busy(&ana, CARL, 0, 1, None)
                .await
                .unwrap()
                .is_none()
        );
    }
}

/// The trust rules moved to `rp_mailauth::trust`; this is how delivery and
/// the rules meet.
#[test]
fn a_forged_local_field_stripped_on_delivery_leaves_no_trust() {
    // What local delivery and inbound SMTP do first: fields naming us
    // go. Here only the forged copy would have said pass.
    let raw = b"Authentication-Results: mail.example.org; dmarc=pass header.from=bank.test\r\n\
        Authentication-Results: elsewhere.test; spf=pass\r\n\
        From: x@bank.test\r\n\r\nbody\r\n";
    let (stripped, removed) = rp_antispam::strip_forged_results(raw, "mail.example.org");
    assert_eq!(removed, 1);
    let fields = rp_mime::header_values(&stripped, "Authentication-Results");
    assert_eq!(
        super::trust::evaluate(&fields, "mail.example.org", "x@bank.test", &[]),
        super::Trust::Unverified
    );
}
