//! The JSCalendar projection (docs/calendar.md section 5.4): every property
//! read and written, and the projection rule: an update of one property
//! leaves every other iCalendar line as it was.

use super::*;

const MINE: &[&str] = &["ana@example.org"];

fn mine() -> Vec<String> {
    MINE.iter().map(|s| s.to_string()).collect()
}

fn parse(text: &str) -> IcalObject {
    rp_ical::parse(text, &rp_ical::Limits::STORED).unwrap()
}

fn base(object: &IcalObject) -> Map<String, Value> {
    let addresses = mine();
    let view = View {
        mine: &addresses,
        sharee: false,
    };
    event_json(object, object.master().unwrap(), &view, true)
}

/// Applies a patch the way `CalendarEvent/set` does and returns the object.
fn update(object: &IcalObject, patch: Value) -> IcalObject {
    let addresses = mine();
    let view = View {
        mine: &addresses,
        sharee: false,
    };
    let old = base(object);
    let mut new = old.clone();
    apply_patch_object(&mut new, patch.as_object().unwrap()).unwrap();
    check_writable(&old, &new).unwrap();
    let mut out = object.clone();
    let at = out
        .root
        .children
        .iter()
        .position(|c| c.name == "VEVENT" && ic::prop(c, "RECURRENCE-ID").is_none())
        .unwrap();
    write_component(&mut out.root.children[at], &old, &new, &addresses, true).unwrap();
    write_overrides(&mut out, &old, &new, &view).unwrap();
    propagate(&mut out, &old, &new, &view).unwrap();
    out
}

/// Unfolded content lines, for comparing what changed.
fn lines(object: &IcalObject) -> Vec<String> {
    let text = object.to_text().replace("\r\n ", "");
    text.split("\r\n")
        .map(str::to_owned)
        .filter(|l| !l.is_empty())
        .collect()
}

fn changed_lines(before: &IcalObject, after: &IcalObject) -> (Vec<String>, Vec<String>) {
    let (a, b) = (lines(before), lines(after));
    let gone = a.iter().filter(|l| !b.contains(l)).cloned().collect();
    let new = b.iter().filter(|l| !a.contains(l)).cloned().collect();
    (gone, new)
}

const APPLE: &str = "BEGIN:VCALENDAR\r\n\
VERSION:2.0\r\n\
PRODID:-//Apple Inc.//macOS 15.1//EN\r\n\
CALSCALE:GREGORIAN\r\n\
BEGIN:VTIMEZONE\r\n\
TZID:Europe/Madrid\r\n\
BEGIN:STANDARD\r\n\
DTSTART:19701025T030000\r\n\
RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n\
TZOFFSETFROM:+0200\r\n\
TZOFFSETTO:+0100\r\n\
TZNAME:CET\r\n\
END:STANDARD\r\n\
END:VTIMEZONE\r\n\
BEGIN:VEVENT\r\n\
CREATED:20261101T090000Z\r\n\
UID:5D5776F6-FF8E-4BFD-AB3E-FE2FE5D4FA91\r\n\
DTEND;TZID=Europe/Madrid:20261130T171500\r\n\
TRANSP:OPAQUE\r\n\
X-APPLE-TRAVEL-ADVISORY-BEHAVIOR:AUTOMATIC\r\n\
SUMMARY:Dentist\r\n\
LAST-MODIFIED:20261101T090000Z\r\n\
DTSTAMP:20261101T090000Z\r\n\
DTSTART;TZID=Europe/Madrid:20261130T163000\r\n\
SEQUENCE:0\r\n\
X-APPLE-STRUCTURED-LOCATION;VALUE=URI;X-TITLE=\"Calle Mayor 1\":geo:40.4,-3.7\r\n\
LOCATION:Calle Mayor 1\\, Madrid\r\n\
BEGIN:VALARM\r\n\
X-WR-ALARMUID:7E9D\r\n\
UID:7E9D\r\n\
TRIGGER:-PT15M\r\n\
ACTION:DISPLAY\r\n\
DESCRIPTION:Reminder\r\n\
END:VALARM\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

const THUNDERBIRD: &str = "BEGIN:VCALENDAR\r\n\
PRODID:-//Mozilla.org/NONSGML Mozilla Calendar V1.1//EN\r\n\
VERSION:2.0\r\n\
BEGIN:VEVENT\r\n\
CREATED:20261101T100000Z\r\n\
LAST-MODIFIED:20261101T100000Z\r\n\
DTSTAMP:20261101T100000Z\r\n\
UID:0d3c1a90-1111-4222-8333-944455556666\r\n\
SUMMARY:Planning\r\n\
ORGANIZER;CN=Ana:mailto:ana@example.org\r\n\
ATTENDEE;CN=Ana;PARTSTAT=ACCEPTED;ROLE=CHAIR:mailto:ana@example.org\r\n\
ATTENDEE;CN=Bo;PARTSTAT=NEEDS-ACTION;ROLE=REQ-PARTICIPANT;RSVP=TRUE:mailto:bo@example.net\r\n\
RRULE:FREQ=WEEKLY;BYDAY=TU\r\n\
DTSTART;TZID=/mozilla.org/20070129_1/Europe/Madrid:20261201T100000\r\n\
DTEND;TZID=/mozilla.org/20070129_1/Europe/Madrid:20261201T110000\r\n\
DESCRIPTION:Weekly planning.\\nBring numbers.\r\n\
X-MOZ-GENERATION:3\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

const OUTLOOK: &str = "BEGIN:VCALENDAR\r\n\
PRODID:-//CalDavSynchronizer//EN\r\n\
VERSION:2.0\r\n\
BEGIN:VEVENT\r\n\
UID:040000008200E00074C5B7101A82E008\r\n\
DTSTAMP:20261101T100000Z\r\n\
DTSTART;VALUE=DATE:20261224\r\n\
DTEND;VALUE=DATE:20261227\r\n\
SUMMARY:Holidays\r\n\
CLASS:PRIVATE\r\n\
TRANSP:TRANSPARENT\r\n\
X-MICROSOFT-CDO-BUSYSTATUS:FREE\r\n\
X-ALT-DESC;FMTTYPE=text/html:<html><body>Off</body></html>\r\n\
END:VEVENT\r\n\
END:VCALENDAR\r\n";

#[test]
fn every_property_reads_as_section_5_4_says() {
    let apple = base(&parse(APPLE));
    assert_eq!(apple["@type"], "Event");
    assert_eq!(apple["uid"], "5D5776F6-FF8E-4BFD-AB3E-FE2FE5D4FA91");
    assert_eq!(apple["title"], "Dentist");
    assert_eq!(apple["start"], "2026-11-30T16:30:00");
    assert_eq!(apple["timeZone"], "Europe/Madrid");
    assert_eq!(apple["duration"], "PT45M");
    assert_eq!(apple["showWithoutTime"], false);
    assert_eq!(apple["status"], "confirmed");
    assert_eq!(apple["freeBusyStatus"], "busy");
    assert_eq!(apple["privacy"], "public");
    assert_eq!(apple["locations"]["1"]["name"], "Calle Mayor 1, Madrid");
    assert_eq!(apple["participants"], Value::Null);
    assert_eq!(apple["isOrigin"], true);
    assert_eq!(apple["created"], "2026-11-01T09:00:00Z");
    assert_eq!(apple["sequence"], 0);
    assert_eq!(
        apple["alerts"]["7E9D"]["trigger"],
        json!({ "@type": "OffsetTrigger", "offset": "-PT15M", "relativeTo": "start" })
    );
    assert_eq!(apple["recurrenceRule"], Value::Null);

    let tb = base(&parse(THUNDERBIRD));
    assert_eq!(tb["timeZone"], "Europe/Madrid", "a prefixed TZID resolves");
    assert_eq!(tb["description"], "Weekly planning.\nBring numbers.");
    assert_eq!(
        tb["recurrenceRule"],
        json!({ "@type": "RecurrenceRule", "frequency": "weekly",
                "byDay": [{ "@type": "NDay", "day": "tu" }] })
    );
    assert_eq!(tb["organizerCalendarAddress"], "mailto:ana@example.org");
    let ana = &tb["participants"][ids::participant("ana@example.org")];
    assert_eq!(ana["isOwner"], true);
    assert_eq!(ana["role"], "chair");
    assert_eq!(ana["participationStatus"], "accepted");
    let bo = &tb["participants"][ids::participant("bo@example.net")];
    assert_eq!(bo["email"], "bo@example.net");
    assert_eq!(bo["calendarAddress"], "mailto:bo@example.net");
    assert_eq!(bo["expectReply"], true);
    assert_eq!(bo["participationStatus"], "needs-action");
    assert_eq!(bo["role"], "required");

    let outlook = base(&parse(OUTLOOK));
    assert_eq!(outlook["showWithoutTime"], true);
    assert_eq!(outlook["start"], "2026-12-24T00:00:00");
    assert_eq!(outlook["timeZone"], Value::Null);
    assert_eq!(outlook["duration"], "P3D");
    assert_eq!(outlook["privacy"], "private");
    assert_eq!(outlook["freeBusyStatus"], "free");
}

#[test]
fn a_sharee_sees_no_alerts_and_only_the_time_of_private_events() {
    let addresses = mine();
    let view = View {
        mine: &addresses,
        sharee: true,
    };
    let object = parse(OUTLOOK);
    let event = event_json(&object, object.master().unwrap(), &view, true);
    assert!(event.get("title").is_none());
    assert_eq!(event["start"], "2026-12-24T00:00:00");
    let apple = parse(APPLE);
    let event = event_json(&apple, apple.master().unwrap(), &view, true);
    assert_eq!(event["alerts"], Value::Null);
    assert_eq!(event["title"], "Dentist");
}

#[test]
fn one_changed_property_rewrites_only_its_lines() {
    for (text, patch, expect_gone, expect_new) in [
        (
            APPLE,
            json!({ "title": "Dentist (moved)" }),
            vec!["SUMMARY:Dentist"],
            vec!["SUMMARY:Dentist (moved)"],
        ),
        (
            APPLE,
            json!({ "freeBusyStatus": "free" }),
            vec!["TRANSP:OPAQUE"],
            vec!["TRANSP:TRANSPARENT"],
        ),
        (
            THUNDERBIRD,
            json!({ "description": "Moved online." }),
            vec!["DESCRIPTION:Weekly planning.\\nBring numbers."],
            vec!["DESCRIPTION:Moved online."],
        ),
        (
            OUTLOOK,
            json!({ "privacy": "public" }),
            vec!["CLASS:PRIVATE"],
            vec!["CLASS:PUBLIC"],
        ),
    ] {
        let before = parse(text);
        let after = update(&before, patch);
        let (gone, new) = changed_lines(&before, &after);
        assert_eq!(gone, expect_gone, "{text}");
        assert_eq!(new, expect_new, "{text}");
    }
}

#[test]
fn moving_an_event_rewrites_its_start_and_end_only() {
    let before = parse(APPLE);
    let after = update(&before, json!({ "start": "2026-11-30T18:00:00" }));
    let (gone, new) = changed_lines(&before, &after);
    assert_eq!(
        gone,
        [
            "DTEND;TZID=Europe/Madrid:20261130T171500",
            "DTSTART;TZID=Europe/Madrid:20261130T163000"
        ]
    );
    assert_eq!(
        new,
        [
            "DTEND;TZID=Europe/Madrid:20261130T184500",
            "DTSTART;TZID=Europe/Madrid:20261130T180000"
        ]
    );
    let json = base(&after);
    assert_eq!(json["duration"], "PT45M");
}

#[test]
fn an_attendee_answer_rewrites_only_their_line() {
    let before = parse(THUNDERBIRD);
    let id = ids::participant("bo@example.net");
    let after = update(
        &before,
        json!({ format!("participants/{id}/participationStatus"): "accepted" }),
    );
    let (gone, new) = changed_lines(&before, &after);
    assert_eq!(gone.len(), 1);
    assert!(gone[0].contains("bo@example.net"));
    assert_eq!(new.len(), 1);
    assert!(new[0].contains("PARTSTAT=ACCEPTED") && new[0].contains("mailto:bo@example.net"));
}

#[test]
fn alerts_are_added_changed_and_removed_one_by_one() {
    let before = parse(APPLE);
    let after = update(
        &before,
        json!({ "alerts/new": { "@type": "Alert", "trigger": { "@type": "OffsetTrigger", "offset": "-P1D" } } }),
    );
    let master = after.master().unwrap();
    assert_eq!(master.children.len(), 2);
    assert_eq!(
        master.children[0],
        before.master().unwrap().children[0],
        "the old alarm is untouched"
    );
    let alerts = base(&after)["alerts"].clone();
    assert_eq!(alerts.as_object().unwrap().len(), 2);
    let removed = update(&after, json!({ "alerts/7E9D": null }));
    assert_eq!(removed.master().unwrap().children.len(), 1);
    let absolute = update(
        &before,
        json!({ "alerts/7E9D/trigger": { "@type": "AbsoluteTrigger", "when": "2026-11-30T14:00:00Z" } }),
    );
    let alarm = &absolute.master().unwrap().children[0];
    assert_eq!(
        ic::prop_value(alarm, "X-WR-ALARMUID"),
        Some("7E9D"),
        "other alarm lines stay"
    );
    assert_eq!(ic::prop_value(alarm, "TRIGGER"), Some("20261130T140000Z"));
}

#[test]
fn overrides_exclusions_and_their_round_trip() {
    let before = parse(THUNDERBIRD);
    let after = update(
        &before,
        json!({
            "recurrenceOverrides": {
                "2026-12-08T10:00:00": { "excluded": true },
                "2026-12-15T10:00:00": { "title": "Planning (long)", "duration": "PT2H" }
            }
        }),
    );
    let master = after.master().unwrap();
    let exdate = ic::prop(master, "EXDATE").unwrap();
    assert_eq!(exdate.value, "20261208T100000");
    let instance = after.overrides().next().unwrap();
    assert_eq!(
        ic::text(instance, "SUMMARY").as_deref(),
        Some("Planning (long)")
    );
    assert_eq!(ic::prop_value(instance, "DTEND"), Some("20261215T120000"));
    let json = base(&after);
    assert_eq!(
        json["recurrenceOverrides"],
        json!({
            "2026-12-08T10:00:00": { "excluded": true },
            "2026-12-15T10:00:00": { "title": "Planning (long)", "duration": "PT2H" }
        })
    );
    // A new title for the series reaches the instance that kept the old.
    let renamed = update(&after, json!({ "title": "Sync" }));
    let json = base(&renamed);
    assert_eq!(
        json["recurrenceOverrides"]["2026-12-15T10:00:00"]["title"],
        "Planning (long)"
    );
    let moved = update(&after, json!({ "description": "New" }));
    let instance = moved.overrides().next().unwrap();
    assert_eq!(ic::text(instance, "DESCRIPTION").as_deref(), Some("New"));
    // Removing the exclusion brings the instance back.
    let back = update(
        &after,
        json!({ "recurrenceOverrides/2026-12-08T10:00:00": null }),
    );
    assert!(ic::prop(back.master().unwrap(), "EXDATE").is_none());
}

#[test]
fn new_events_are_written_in_canonical_form() {
    let addresses = mine();
    let event = json!({
        "title": "Planning",
        "start": "2026-12-01T10:00:00",
        "timeZone": "Europe/Madrid",
        "duration": "PT1H",
        "recurrenceRule": { "frequency": "weekly", "byDay": [{ "day": "tu" }], "until": "2026-12-29T10:00:00" },
        "participants": {
            "a": { "name": "Ana", "calendarAddress": "mailto:ana@example.org", "isOwner": true },
            "b": { "name": "Bo", "calendarAddress": "mailto:bo@example.org", "expectReply": true }
        },
        "alerts": { "1": { "trigger": { "@type": "OffsetTrigger", "offset": "-PT15M" } } },
        "locations": { "1": { "name": "Room 2" } },
        "privacy": "private"
    });
    let object = new_object(event.as_object().unwrap(), "u-1", &addresses, 1_790_000_000).unwrap();
    object.validate_stored().unwrap();
    let master = object.master().unwrap();
    assert_eq!(ic::prop_value(master, "DTSTART"), Some("20261201T100000"));
    assert_eq!(
        ic::prop(master, "DTSTART").unwrap().param("TZID"),
        Some("Europe/Madrid")
    );
    assert_eq!(
        ic::prop_value(master, "RRULE"),
        Some("FREQ=WEEKLY;BYDAY=TU;UNTIL=20261229T090000Z")
    );
    assert!(object.root.children.iter().any(|c| c.name == "VTIMEZONE"));
    assert_eq!(ic::organizer(master).as_deref(), Some("ana@example.org"));
    assert_eq!(
        ic::partstat(ic::attendee(master, "ana@example.org").unwrap()),
        "ACCEPTED"
    );
    assert_eq!(
        ic::partstat(ic::attendee(master, "bo@example.org").unwrap()),
        "NEEDS-ACTION"
    );
    let json = base(&object);
    assert_eq!(json["recurrenceRule"]["until"], "2026-12-29T10:00:00");
    assert_eq!(json["locations"]["1"]["name"], "Room 2");
    assert_eq!(json["privacy"], "private");
    let alert_id = json["alerts"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    assert_ne!(alert_id, "1", "the server names the alarms it writes");

    // All-day and floating shapes.
    let all_day =
        json!({ "start": "2026-12-24T00:00:00", "showWithoutTime": true, "duration": "P2D" });
    let object = new_object(all_day.as_object().unwrap(), "u-2", &addresses, 0).unwrap();
    let master = object.master().unwrap();
    assert_eq!(ic::prop_value(master, "DTSTART"), Some("20261224"));
    assert_eq!(ic::prop_value(master, "DTEND"), Some("20261226"));
    let bad = json!({ "start": "2026-12-24T10:00:00", "showWithoutTime": true });
    assert!(new_object(bad.as_object().unwrap(), "u-3", &addresses, 0).is_err());
    let utc = json!({ "start": "2026-12-24T10:00:00", "timeZone": "Etc/UTC" });
    let object = new_object(utc.as_object().unwrap(), "u-4", &addresses, 0).unwrap();
    assert_eq!(
        ic::prop_value(object.master().unwrap(), "DTSTART"),
        Some("20261224T100000Z")
    );
}

#[test]
fn bad_input_is_refused_with_the_property() {
    let addresses = mine();
    let cases = [
        (
            json!({ "start": "2026-12-01T10:00:00", "timeZone": "Mars/Olympus" }),
            "timeZone",
        ),
        (json!({ "start": "nope" }), "start"),
        (
            json!({ "start": "2026-12-01T10:00:00", "privacy": "secret" }),
            "privacy",
        ),
        (
            json!({ "start": "2026-12-01T10:00:00", "participants": {
                "a": { "calendarAddress": "mailto:x@example.org", "isOwner": true } } }),
            "participants",
        ),
        (
            json!({ "start": "2026-12-01T10:00:00", "participants": {
                "a": { "calendarAddress": "tel:+34", "isOwner": true } } }),
            "participants",
        ),
        (
            json!({ "start": "2026-12-01T10:00:00", "recurrenceRule": { "frequency": "weekly", "rscale": "hebrew" } }),
            "recurrenceRule",
        ),
        (
            json!({ "start": "2026-12-01T10:00:00", "keywords": { "a": true } }),
            "keywords",
        ),
    ];
    for (event, property) in cases {
        let map = event.as_object().unwrap();
        let error = check_writable(&Map::new(), map)
            .and_then(|()| new_object(map, "u", &addresses, 0).map(|_| ()))
            .unwrap_err();
        assert_eq!(error["type"], "invalidProperties", "{event}");
        assert!(
            error["properties"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p == property),
            "{event}: {error}"
        );
    }
}

#[test]
fn utc_and_local_formats() {
    assert_eq!(utc_iso(0), "1970-01-01T00:00:00Z");
    assert_eq!(parse_utc("2026-12-01T09:00:00Z"), Some(1_796_115_600));
    assert_eq!(parse_utc("2026-12-01T09:00:00"), None);
    assert_eq!(
        parse_local("2026-12-01T09:00:00").map(local_iso).as_deref(),
        Some("2026-12-01T09:00:00")
    );
    assert_eq!(parse_local("2026-13-01T09:00:00"), None);
}
