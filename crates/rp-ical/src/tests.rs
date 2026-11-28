use super::*;
use crate::freebusy::{Busy, Period};
use crate::recur::{Local, expand};
use crate::value::Duration;
use jiff::civil::{Date, date};

const CORPUS: [(&str, &str); 5] = [
    ("apple", include_str!("../tests/corpus/apple.ics")),
    (
        "thunderbird",
        include_str!("../tests/corpus/thunderbird.ics"),
    ),
    ("davx5", include_str!("../tests/corpus/davx5.ics")),
    ("outlook", include_str!("../tests/corpus/outlook.ics")),
    ("quirks", include_str!("../tests/corpus/quirks.ics")),
];

fn obj(text: &str) -> IcalObject {
    parse(&text.replace('\n', "\r\n"), &Limits::STORED).unwrap()
}

fn utc(text: &str) -> i64 {
    text.parse::<jiff::Timestamp>().unwrap().as_second()
}

fn zone(name: &str) -> TimeZone {
    tz::iana(name).unwrap()
}

/// The UTC starts of the instances in a window, as RFC 3339 strings.
fn starts(object: &IcalObject, from: &str, to: &str) -> Vec<String> {
    expand(object, utc(from), utc(to), &TimeZone::UTC, 1000)
        .instances
        .iter()
        .map(|i| jiff::Timestamp::from_second(i.start).unwrap().to_string())
        .collect()
}

/// Local starts in New York, as `YYYY-MM-DDTHH:MM`.
fn local_starts(rule: &str, start: &str, extra: &str, count: usize) -> Vec<String> {
    let text = format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:x\nBEGIN:VEVENT\nUID:r\nDTSTAMP:19970101T000000Z\n\
         DTSTART;TZID=America/New_York:{start}\nRRULE:{rule}\n{extra}END:VEVENT\nEND:VCALENDAR\n"
    );
    let object = obj(&text);
    let ny = zone("America/New_York");
    expand(
        &object,
        utc("1996-01-01T00:00:00Z"),
        utc("2010-01-01T00:00:00Z"),
        &TimeZone::UTC,
        count,
    )
    .instances
    .iter()
    .map(|i| {
        assert_eq!(tz::to_local(i.start, &ny), i.local_start);
        i.local_start.strftime("%Y-%m-%dT%H:%M").to_string()
    })
    .collect()
}

#[test]
fn corpus_round_trips_byte_for_byte() {
    for (name, text) in CORPUS {
        assert!(text.contains("\r\n"), "{name} has CRLF");
        let object = parse(text, &Limits::STORED).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(object.to_text(), text, "{name}");
        // Once more through LF only: the result is the CRLF text.
        let lf = text.replace("\r\n", "\n");
        assert_eq!(
            parse(&lf, &Limits::STORED).unwrap().to_text(),
            text,
            "{name} LF"
        );
    }
}

#[test]
fn corpus_objects_are_valid_stored_objects() {
    for (name, text) in CORPUS {
        let object = parse(text, &Limits::STORED).unwrap();
        object
            .validate_stored()
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(object.uid().is_some());
    }
}

#[test]
fn parser_reads_parameters_folds_and_escapes() {
    let object = parse(CORPUS[4].1, &Limits::STORED).unwrap();
    let event = object.master().unwrap();
    let summary = event.prop("SUMMARY").unwrap().text();
    assert!(
        summary
            .starts_with("Line with a long text that goes on and on so that it needs to be folded")
    );
    assert!(summary.ends_with("; and it keeps a semicolon"));
    assert!(summary.contains(", because"));
    let attendee = event.prop("ATTENDEE").unwrap();
    assert_eq!(attendee.param("CN"), Some("Doe, Jane"));
    assert_eq!(
        attendee.param_values("DELEGATED-FROM"),
        ["mailto:a@example.org", "mailto:b@example.org"]
    );
    assert_eq!(attendee.param("X-CUSTOM"), Some("\"quoted\" value^"));
    assert_eq!(
        value::cal_address(&attendee.value).as_deref(),
        Some("jane@example.org")
    );
    assert_eq!(
        value::split_list(event.value("CATEGORIES").unwrap()),
        ["Work", "Plans\\,2026"]
    );
    let emoji = event.prop("X-EMOJI").unwrap().value.clone();
    assert!(emoji.contains("multibyte sequence ✓✓✓"));
    let apple = parse(CORPUS[0].1, &Limits::STORED).unwrap();
    let location = apple
        .master()
        .unwrap()
        .prop("X-APPLE-STRUCTURED-LOCATION")
        .unwrap();
    assert_eq!(location.param("X-TITLE"), Some("Sala Azul, planta 2"));
    assert_eq!(location.param("X-APPLE-RADIUS"), Some("70.58"));
    assert_eq!(location.value, "geo:40.416775,-3.703790");
}

#[test]
fn edited_lines_are_rewritten_and_the_rest_kept() {
    for (name, text) in CORPUS {
        let mut object = parse(text, &Limits::STORED).unwrap();
        let master = object
            .events_mut()
            .next()
            .unwrap_or_else(|| panic!("{name}"));
        master.set(Line::text_value("SUMMARY", "Nuevo título, con coma"));
        let written = object.to_text();
        let before: Vec<&str> = text.split("\r\n").collect();
        let after: Vec<&str> = written.split("\r\n").collect();
        assert!(
            written.contains("SUMMARY:Nuevo título\\, con coma\r\n"),
            "{name}"
        );
        // Every line that was not the summary is still there, in order.
        let kept: Vec<&str> = before
            .iter()
            .filter(|l| !l.starts_with("SUMMARY") && !l.starts_with(' '))
            .copied()
            .collect();
        let remaining: Vec<&str> = after
            .iter()
            .filter(|l| !l.starts_with("SUMMARY") && !l.starts_with(' '))
            .copied()
            .collect();
        assert_eq!(kept, remaining, "{name}");
    }
}

#[test]
fn new_lines_fold_at_75_octets_without_splitting_characters() {
    let mut object = IcalObject::new();
    let mut event = Component::new("VEVENT");
    event.push(Line::new("UID", "x"));
    event.push(Line::text_value("DESCRIPTION", &"ñ".repeat(100)));
    event.push(
        Line::new("ATTENDEE", "mailto:a@example.org")
            .with_param("CN", "Doe; Jane \"J\"")
            .with_param("ROLE", "CHAIR"),
    );
    object.root.children.push(event);
    let text = object.to_text();
    for line in text.split("\r\n") {
        assert!(line.len() <= 75, "{line:?} is {} octets", line.len());
    }
    assert!(text.contains("CN=\"Doe; Jane ^'J^'\""));
    let back = parse(&text, &Limits::STORED).unwrap();
    let event = back.master().unwrap();
    assert_eq!(event.prop("DESCRIPTION").unwrap().text(), "ñ".repeat(100));
    assert_eq!(
        event.prop("ATTENDEE").unwrap().param("CN"),
        Some("Doe; Jane \"J\"")
    );
    assert_eq!(back.to_text(), text);
}

#[test]
fn children_keep_their_place_among_properties() {
    let text = CORPUS[4].1;
    let mut object = parse(text, &Limits::STORED).unwrap();
    object
        .events_mut()
        .next()
        .unwrap()
        .set(Line::new("SEQUENCE", "1"));
    let written = object.to_text();
    let child = written.find("BEGIN:X-CUSTOM-THING").unwrap();
    let after = written.find("X-AFTER-THE-CHILD").unwrap();
    assert!(child < after);
}

#[test]
fn limits_are_enforced() {
    let text = CORPUS[1].1;
    let tight = |f: fn(&mut Limits)| {
        let mut limits = Limits::STORED;
        f(&mut limits);
        parse(text, &limits)
    };
    assert_eq!(tight(|l| l.max_size = 100), Err(IcalError::TooLarge));
    assert_eq!(tight(|l| l.max_lines = 10), Err(IcalError::TooManyLines));
    assert_eq!(
        tight(|l| l.max_attendees = 1),
        Err(IcalError::TooManyAttendees)
    );
    assert_eq!(
        tight(|l| l.max_overrides = 0),
        Err(IcalError::TooManyOverrides)
    );
    assert!(tight(|l| l.max_overrides = 1).is_ok());
}

#[test]
fn malformed_text_is_a_syntax_error() {
    for bad in [
        "",
        "hello",
        "BEGIN:VEVENT\nEND:VEVENT\n",
        "BEGIN:VCALENDAR\nVERSION:2.0\n",
        "BEGIN:VCALENDAR\nBEGIN:VEVENT\nEND:VCALENDAR\n",
        "BEGIN:VCALENDAR\nNO COLON\nEND:VCALENDAR\n",
        "BEGIN:VCALENDAR\nX;P\"=1:a\nEND:VCALENDAR\n",
        "BEGIN:VCALENDAR\nX;P=\"open:a\nEND:VCALENDAR\n",
        "BEGIN:VCALENDAR\nEND:VCALENDAR\nBEGIN:VCALENDAR\nEND:VCALENDAR\n",
        "VERSION:2.0\nBEGIN:VCALENDAR\nEND:VCALENDAR\n",
    ] {
        let result = parse(bad, &Limits::STORED);
        assert!(
            matches!(result, Err(IcalError::Syntax { .. })),
            "{bad:?}: {result:?}"
        );
    }
}

fn stored(body: &str) -> Result<(), IcalError> {
    let text = format!("BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:x\n{body}END:VCALENDAR\n");
    parse(&text.replace('\n', "\r\n"), &Limits::STORED)?.validate_stored()
}

const EVENT: &str =
    "BEGIN:VEVENT\nUID:a\nDTSTAMP:20260101T000000Z\nDTSTART:20260101T100000Z\nEND:VEVENT\n";

#[test]
fn stored_object_rules() {
    assert_eq!(stored(EVENT), Ok(()));
    assert!(matches!(
        stored("BEGIN:VTODO\nUID:a\nEND:VTODO\n"),
        Err(IcalError::UnsupportedComponent(c)) if c == "VTODO"
    ));
    let invalid = |body: &str| matches!(stored(body), Err(IcalError::InvalidObject(_)));
    assert!(invalid(""), "no VEVENT");
    assert!(invalid(&format!("METHOD:REQUEST\n{EVENT}")));
    assert!(invalid(
        &format!("{EVENT}{}", EVENT.replace("UID:a", "UID:b")).replace(
            "UID:b\nDTSTAMP",
            "UID:b\nRECURRENCE-ID:20260101T100000Z\nDTSTAMP"
        )
    ));
    assert!(invalid(&format!("{EVENT}{EVENT}")), "two masters");
    let rid = EVENT.replace("UID:a\n", "UID:a\nRECURRENCE-ID:20260108T100000Z\n");
    assert_eq!(stored(&format!("{EVENT}{rid}")), Ok(()));
    assert!(
        invalid(&format!("{EVENT}{rid}{rid}")),
        "repeated RECURRENCE-ID"
    );
    assert!(invalid(&EVENT.replace("DTSTART:20260101T100000Z\n", "")));
    assert!(invalid(&EVENT.replace("UID:a\n", "")));
    assert!(invalid(&EVENT.replace(
        "END:VEVENT",
        "DTEND:20260101T110000Z\nDURATION:PT1H\nEND:VEVENT"
    )));
    assert!(invalid(
        &EVENT.replace("END:VEVENT", "DTEND:20260101T090000Z\nEND:VEVENT")
    ));
    assert!(invalid(&EVENT.replace(
        "END:VEVENT",
        "RRULE:FREQ=DAILY\nRRULE:FREQ=WEEKLY\nEND:VEVENT"
    )));
    assert!(invalid(
        &EVENT.replace("END:VEVENT", "DTEND;VALUE=DATE:20260102\nEND:VEVENT")
    ));
    assert_eq!(
        stored(&EVENT.replace("20260101T100000Z", "18991231T100000Z")),
        Err(IcalError::BeforeMinDate)
    );
    assert_eq!(
        stored(&EVENT.replace("END:VEVENT", "DTEND:21000102T000000Z\nEND:VEVENT")),
        Err(IcalError::AfterMaxDate)
    );
    // What we cannot interpret is still kept.
    assert_eq!(
        stored(&EVENT.replace(
            "DTSTART:20260101T100000Z",
            "DTSTART;TZID=Nowhere/Special:20260101T100000\nEXRULE:FREQ=DAILY\nRRULE:FREQ=FORTNIGHTLY"
        )),
        Ok(())
    );
    let long = "x".repeat(513);
    assert!(invalid(&EVENT.replace("UID:a", &format!("UID:{long}"))));
}

#[test]
fn index_of_simple_recurring_and_floating_objects() {
    let single = obj(&format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:x\n{}END:VCALENDAR\n",
        EVENT.replace(
            "END:VEVENT",
            "DTEND:20260101T110000Z\nORGANIZER:MAILTO:Ana@Example.org\nSEQUENCE:3\nEND:VEVENT"
        )
    ));
    let index = single.index(&TimeZone::UTC);
    assert_eq!(index.uid, "a");
    assert_eq!(index.first_start, utc("2026-01-01T10:00:00Z"));
    assert_eq!(index.last_end, Some(utc("2026-01-01T11:00:00Z")));
    assert!(!index.is_recurring);
    assert_eq!(index.organizer.as_deref(), Some("ana@example.org"));
    assert_eq!(index.sequence, 3);

    let forever = parse(CORPUS[0].1, &Limits::STORED)
        .unwrap()
        .index(&TimeZone::UTC);
    assert!(forever.is_recurring);
    assert_eq!(forever.first_start, utc("2026-12-01T09:00:00Z"));
    assert_eq!(forever.last_end, None);

    // Until 1 January 2027: the last Wednesday is 30 December, 09:00-10:00
    // in Berlin; the moved instance is inside that too.
    let until = parse(CORPUS[1].1, &Limits::STORED)
        .unwrap()
        .index(&TimeZone::UTC);
    assert_eq!(until.first_start, utc("2026-11-30T08:00:00Z"));
    assert_eq!(until.last_end, Some(utc("2026-12-30T09:00:00Z")));

    let birthday = parse(CORPUS[2].1, &Limits::STORED)
        .unwrap()
        .index(&TimeZone::UTC);
    assert_eq!(
        birthday.first_start,
        utc("2026-12-12T00:00:00Z") - 14 * 3600
    );
    assert_eq!(birthday.last_end, None);

    let counted = obj(&local_rule_object("FREQ=DAILY;COUNT=3", "20261101T090000"));
    let index = counted.index(&TimeZone::UTC);
    assert_eq!(index.last_end, Some(utc("2026-11-03T15:00:00Z")));
}

fn local_rule_object(rule: &str, start: &str) -> String {
    format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:x\nBEGIN:VEVENT\nUID:r\nDTSTAMP:20260101T000000Z\n\
         DTSTART;TZID=America/New_York:{start}\nDURATION:PT1H\nRRULE:{rule}\nEND:VEVENT\nEND:VCALENDAR\n"
    )
}

// RFC 5545 §3.8.5.3, with DTSTART in America/New_York as the RFC has it.

#[test]
fn rfc_daily_for_10_occurrences() {
    let got = local_starts("FREQ=DAILY;COUNT=10", "19970902T090000", "", 100);
    let want: Vec<String> = (2..=11).map(|d| format!("1997-09-{d:02}T09:00")).collect();
    assert_eq!(got, want);
}

#[test]
fn rfc_daily_until_december_24_keeps_the_wall_clock() {
    let object = obj(&local_rule_object(
        "FREQ=DAILY;UNTIL=19971224T000000Z",
        "19970902T090000",
    ));
    let all = expand(
        &object,
        utc("1997-01-01T00:00:00Z"),
        utc("1998-06-01T00:00:00Z"),
        &TimeZone::UTC,
        1000,
    );
    assert_eq!(all.instances.len(), 113);
    let ny = zone("America/New_York");
    assert!(
        all.instances
            .iter()
            .all(|i| tz::to_local(i.start, &ny).hour() == 9)
    );
    assert_eq!(all.instances[0].start, utc("1997-09-02T13:00:00Z"));
    assert_eq!(all.instances[112].start, utc("1997-12-23T14:00:00Z"));
}

#[test]
fn rfc_interval_and_weekly_rules() {
    let every_other = local_starts("FREQ=DAILY;INTERVAL=2", "19970902T090000", "", 4);
    assert_eq!(
        every_other,
        [
            "1997-09-02T09:00",
            "1997-09-04T09:00",
            "1997-09-06T09:00",
            "1997-09-08T09:00"
        ]
    );
    let ten_days = local_starts("FREQ=DAILY;INTERVAL=10;COUNT=5", "19970902T090000", "", 100);
    assert_eq!(
        ten_days,
        [
            "1997-09-02T09:00",
            "1997-09-12T09:00",
            "1997-09-22T09:00",
            "1997-10-02T09:00",
            "1997-10-12T09:00"
        ]
    );
    let weekly = local_starts("FREQ=WEEKLY;COUNT=10", "19970902T090000", "", 100);
    assert_eq!(weekly.len(), 10);
    assert_eq!(weekly[9], "1997-11-04T09:00");
    let mwf = local_starts(
        "FREQ=WEEKLY;INTERVAL=2;UNTIL=19971224T000000Z;WKST=SU;BYDAY=MO,WE,FR",
        "19970901T090000",
        "",
        100,
    );
    let days: Vec<&str> = mwf.iter().map(|s| &s[5..10]).collect();
    assert_eq!(
        days,
        [
            "09-01", "09-03", "09-05", "09-15", "09-17", "09-19", "09-29", "10-01", "10-03",
            "10-13", "10-15", "10-17", "10-27", "10-29", "10-31", "11-10", "11-12", "11-14",
            "11-24", "11-26", "11-28", "12-08", "12-10", "12-12", "12-22"
        ]
    );
    let wkst_mo = local_starts(
        "FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=MO",
        "19970805T090000",
        "",
        100,
    );
    assert_eq!(
        wkst_mo,
        [
            "1997-08-05T09:00",
            "1997-08-10T09:00",
            "1997-08-19T09:00",
            "1997-08-24T09:00"
        ]
    );
    let wkst_su = local_starts(
        "FREQ=WEEKLY;INTERVAL=2;COUNT=4;BYDAY=TU,SU;WKST=SU",
        "19970805T090000",
        "",
        100,
    );
    assert_eq!(
        wkst_su,
        [
            "1997-08-05T09:00",
            "1997-08-17T09:00",
            "1997-08-19T09:00",
            "1997-08-31T09:00"
        ]
    );
}

#[test]
fn rfc_monthly_rules() {
    let first_friday = local_starts(
        "FREQ=MONTHLY;COUNT=10;BYDAY=1FR",
        "19970905T090000",
        "",
        100,
    );
    let dates: Vec<&str> = first_friday.iter().map(|s| &s[..10]).collect();
    assert_eq!(
        dates,
        [
            "1997-09-05",
            "1997-10-03",
            "1997-11-07",
            "1997-12-05",
            "1998-01-02",
            "1998-02-06",
            "1998-03-06",
            "1998-04-03",
            "1998-05-01",
            "1998-06-05"
        ]
    );
    let second_last_monday = local_starts(
        "FREQ=MONTHLY;COUNT=6;BYDAY=-2MO",
        "19970922T090000",
        "",
        100,
    );
    let dates: Vec<&str> = second_last_monday.iter().map(|s| &s[..10]).collect();
    assert_eq!(
        dates,
        [
            "1997-09-22",
            "1997-10-20",
            "1997-11-17",
            "1997-12-22",
            "1998-01-19",
            "1998-02-16"
        ]
    );
    let last_weekday = local_starts(
        "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-1",
        "19970930T090000",
        "",
        7,
    );
    let dates: Vec<&str> = last_weekday.iter().map(|s| &s[..10]).collect();
    assert_eq!(
        dates,
        [
            "1997-09-30",
            "1997-10-31",
            "1997-11-28",
            "1997-12-31",
            "1998-01-30",
            "1998-02-27",
            "1998-03-31"
        ]
    );
    let friday_13th = local_starts(
        "FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13",
        "19970902T090000",
        "EXDATE;TZID=America/New_York:19970902T090000\n",
        5,
    );
    let dates: Vec<&str> = friday_13th.iter().map(|s| &s[..10]).collect();
    assert_eq!(
        dates,
        [
            "1998-02-13",
            "1998-03-13",
            "1998-11-13",
            "1999-08-13",
            "2000-10-13"
        ]
    );
    let invalid_dates = local_starts(
        "FREQ=MONTHLY;BYMONTHDAY=15,30;COUNT=5",
        "20070115T090000",
        "",
        100,
    );
    let dates: Vec<&str> = invalid_dates.iter().map(|s| &s[..10]).collect();
    assert_eq!(
        dates,
        [
            "2007-01-15",
            "2007-01-30",
            "2007-02-15",
            "2007-03-15",
            "2007-03-30"
        ]
    );
}

#[test]
fn rfc_yearly_rules() {
    let june_july = local_starts(
        "FREQ=YEARLY;COUNT=10;BYMONTH=6,7",
        "19970610T090000",
        "",
        100,
    );
    assert_eq!(june_july.len(), 10);
    assert_eq!(june_july[1], "1997-07-10T09:00");
    assert_eq!(june_july[9], "2001-07-10T09:00");
    let election = local_starts(
        "FREQ=YEARLY;INTERVAL=4;BYMONTH=11;BYDAY=TU;BYMONTHDAY=2,3,4,5,6,7,8",
        "19961105T090000",
        "",
        3,
    );
    let dates: Vec<&str> = election.iter().map(|s| &s[..10]).collect();
    assert_eq!(dates, ["1996-11-05", "2000-11-07", "2004-11-02"]);
    let twentieth_monday = local_starts("FREQ=YEARLY;BYDAY=20MO", "19970519T090000", "", 3);
    let dates: Vec<&str> = twentieth_monday.iter().map(|s| &s[..10]).collect();
    assert_eq!(dates, ["1997-05-19", "1998-05-18", "1999-05-17"]);
    let week_20 = local_starts("FREQ=YEARLY;BYWEEKNO=20;BYDAY=MO", "19970512T090000", "", 3);
    let dates: Vec<&str> = week_20.iter().map(|s| &s[..10]).collect();
    assert_eq!(dates, ["1997-05-12", "1998-05-11", "1999-05-17"]);
}

#[test]
fn rfc_minutely_rule() {
    let quarter = local_starts(
        "FREQ=MINUTELY;INTERVAL=15;COUNT=6",
        "19970902T090000",
        "",
        100,
    );
    assert_eq!(
        quarter,
        [
            "1997-09-02T09:00",
            "1997-09-02T09:15",
            "1997-09-02T09:30",
            "1997-09-02T09:45",
            "1997-09-02T10:00",
            "1997-09-02T10:15"
        ]
    );
}

fn zoned_weekly(zone_name: &str, start: &str, end: &str) -> IcalObject {
    obj(&format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:x\nBEGIN:VEVENT\nUID:w\nDTSTAMP:20260101T000000Z\n\
         DTSTART;TZID={zone_name}:{start}\nDTEND;TZID={zone_name}:{end}\nRRULE:FREQ=WEEKLY\n\
         END:VEVENT\nEND:VCALENDAR\n"
    ))
}

#[test]
fn dst_madrid_weekly_keeps_nine_oclock() {
    let object = zoned_weekly("Europe/Madrid", "20260323T090000", "20260323T100000");
    assert_eq!(
        starts(&object, "2026-03-20T00:00:00Z", "2026-04-01T00:00:00Z"),
        ["2026-03-23T08:00:00Z", "2026-03-30T07:00:00Z"]
    );
}

#[test]
fn dst_gap_lands_after_it_and_fold_takes_the_first() {
    let gap = obj(&local_rule_object("FREQ=DAILY;COUNT=1", "20260308T023000"));
    let instance = &expand(
        &gap,
        utc("2026-03-01T00:00:00Z"),
        utc("2026-04-01T00:00:00Z"),
        &TimeZone::UTC,
        10,
    )
    .instances[0];
    // 02:30 does not exist in New York that night: it is 03:30 EDT.
    assert_eq!(instance.start, utc("2026-03-08T07:30:00Z"));
    let fold = obj(&local_rule_object("FREQ=DAILY;COUNT=1", "20261101T013000"));
    let instance = &expand(
        &fold,
        utc("2026-10-01T00:00:00Z"),
        utc("2026-12-01T00:00:00Z"),
        &TimeZone::UTC,
        10,
    )
    .instances[0];
    // 01:30 happens twice: the first, in EDT.
    assert_eq!(instance.start, utc("2026-11-01T05:30:00Z"));
    let madrid_gap = zoned_weekly("Europe/Madrid", "20260329T023000", "20260329T033000");
    assert_eq!(
        starts(&madrid_gap, "2026-03-28T00:00:00Z", "2026-03-30T00:00:00Z"),
        ["2026-03-29T01:30:00Z"]
    );
}

#[test]
fn dst_overnight_event_ends_at_six_on_the_short_night() {
    let object = obj(
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:x\nBEGIN:VEVENT\nUID:n\nDTSTAMP:20260101T000000Z\n\
         DTSTART;TZID=Europe/Madrid:20260327T220000\nDTEND;TZID=Europe/Madrid:20260328T060000\n\
         RRULE:FREQ=DAILY;COUNT=3\nEND:VEVENT\nEND:VCALENDAR\n",
    );
    let all = expand(
        &object,
        utc("2026-03-27T00:00:00Z"),
        utc("2026-04-01T00:00:00Z"),
        &TimeZone::UTC,
        10,
    );
    let madrid = zone("Europe/Madrid");
    let lengths: Vec<i64> = all.instances.iter().map(|i| i.end - i.start).collect();
    assert_eq!(lengths, [8 * 3600, 7 * 3600, 8 * 3600]);
    for instance in &all.instances {
        assert_eq!(tz::to_local(instance.end, &madrid).hour(), 6);
    }
}

#[test]
fn dst_lord_howe_half_hour_and_santiago() {
    let lord_howe = zoned_weekly("Australia/Lord_Howe", "20260927T090000", "20260927T100000");
    assert_eq!(
        starts(&lord_howe, "2026-09-26T00:00:00Z", "2026-10-05T00:00:00Z"),
        ["2026-09-26T22:30:00Z", "2026-10-03T22:00:00Z"]
    );
    let santiago = zoned_weekly("America/Santiago", "20260329T100000", "20260329T110000");
    assert_eq!(
        starts(&santiago, "2026-03-28T00:00:00Z", "2026-04-06T00:00:00Z"),
        ["2026-03-29T13:00:00Z", "2026-04-05T14:00:00Z"]
    );
}

#[test]
fn utc_until_is_read_in_the_event_zone() {
    // 13:00Z is 09:00 EDT on 5 September: that instance is included.
    let got = local_starts(
        "FREQ=DAILY;UNTIL=19970905T130000Z",
        "19970902T090000",
        "",
        100,
    );
    assert_eq!(got.len(), 4);
    // A date UNTIL with a date-time start means the whole day.
    let got = local_starts("FREQ=DAILY;UNTIL=19970905", "19970902T090000", "", 100);
    assert_eq!(got.len(), 4);
}

#[test]
fn overrides_exdates_and_rdates() {
    let object = parse(CORPUS[1].1, &Limits::STORED).unwrap();
    let all = expand(
        &object,
        utc("2026-11-30T00:00:00Z"),
        utc("2026-12-10T00:00:00Z"),
        &TimeZone::UTC,
        100,
    );
    let summary: Vec<(String, usize)> = all
        .instances
        .iter()
        .map(|i| {
            (
                jiff::Timestamp::from_second(i.start).unwrap().to_string(),
                i.component,
            )
        })
        .collect();
    // Mon 30 Nov, Wed 2 Dec moved to 14:00, Mon 7 Dec excluded, Wed 9 Dec.
    assert_eq!(
        summary,
        [
            ("2026-11-30T08:00:00Z".to_owned(), 0),
            ("2026-12-02T13:00:00Z".to_owned(), 1),
            ("2026-12-09T08:00:00Z".to_owned(), 0),
        ]
    );
    let moved = &all.instances[1];
    assert_eq!(moved.recurrence_id, Some(date(2026, 12, 2).at(9, 0, 0, 0)));
    assert!(recur::is_instance(
        &object,
        &date(2026, 12, 2).at(9, 0, 0, 0)
    ));
    assert!(recur::is_instance(
        &object,
        &date(2026, 12, 14).at(9, 0, 0, 0)
    ));
    assert!(
        !recur::is_instance(&object, &date(2026, 12, 7).at(9, 0, 0, 0)),
        "excluded"
    );
    assert!(
        !recur::is_instance(&object, &date(2026, 12, 8).at(9, 0, 0, 0)),
        "a Tuesday"
    );
    assert!(
        !recur::is_instance(&object, &date(2027, 1, 4).at(9, 0, 0, 0)),
        "after UNTIL"
    );

    let rdates = parse(CORPUS[4].1, &Limits::STORED).unwrap();
    let all = expand(
        &rdates,
        utc("2026-11-01T00:00:00Z"),
        utc("2026-12-01T00:00:00Z"),
        &TimeZone::UTC,
        100,
    );
    let spans: Vec<i64> = all.instances.iter().map(|i| i.end - i.start).collect();
    assert_eq!(spans, [5400, 7200, 3600]);
}

#[test]
fn floating_and_all_day_use_the_given_zone() {
    let birthday = parse(CORPUS[2].1, &Limits::STORED).unwrap();
    let madrid = zone("Europe/Madrid");
    let all = expand(
        &birthday,
        utc("2026-12-01T00:00:00Z"),
        utc("2027-01-01T00:00:00Z"),
        &madrid,
        10,
    );
    let instance = &all.instances[0];
    assert!(instance.all_day && instance.floating);
    assert_eq!(instance.start, utc("2026-12-11T23:00:00Z"));
    assert_eq!(instance.end, utc("2026-12-12T23:00:00Z"));
    assert_eq!(instance.local_start, date(2026, 12, 12).at(0, 0, 0, 0));
}

#[test]
fn caps_and_unexpandable_rules() {
    let every_minute = obj(&local_rule_object("FREQ=MINUTELY", "20260101T000000"));
    let all = expand(
        &every_minute,
        utc("2026-01-01T00:00:00Z"),
        utc("2026-02-01T00:00:00Z"),
        &TimeZone::UTC,
        1000,
    );
    assert_eq!(all.instances.len(), 1000);
    assert!(all.truncated);
    let nonsense = obj(&local_rule_object("FREQ=FORTNIGHTLY", "20260101T090000"));
    let all = expand(
        &nonsense,
        utc("2026-01-01T00:00:00Z"),
        utc("2027-01-01T00:00:00Z"),
        &TimeZone::UTC,
        1000,
    );
    assert_eq!(all.instances.len(), 1, "the first instance only");
    let rscale = obj(&local_rule_object(
        "RSCALE=HEBREW;FREQ=YEARLY",
        "20260101T090000",
    ));
    let all = expand(
        &rscale,
        utc("2026-01-01T00:00:00Z"),
        utc("2030-01-01T00:00:00Z"),
        &TimeZone::UTC,
        1000,
    );
    assert_eq!(all.instances.len(), 1);
    let gregorian = obj(&local_rule_object(
        "RSCALE=GREGORIAN;FREQ=YEARLY",
        "20260101T090000",
    ));
    let all = expand(
        &gregorian,
        utc("2026-01-01T00:00:00Z"),
        utc("2030-01-01T00:00:00Z"),
        &TimeZone::UTC,
        1000,
    );
    assert_eq!(all.instances.len(), 4);
}

/// The simple rule shapes against a naive day-by-day generator.
#[test]
fn simple_rules_match_a_naive_generator() {
    let madrid = zone("Europe/Madrid");
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    for _ in 0..60 {
        let start = date(2025, 1, 1)
            .checked_add(jiff::Span::new().days(next(700) as i64))
            .unwrap()
            .at(next(24) as i8, (next(4) * 15) as i8, 0, 0);
        let interval = 1 + next(3) as i64;
        let (rule, matches): (String, Box<dyn Fn(Date) -> bool>) = match next(3) {
            0 => (
                format!("FREQ=DAILY;INTERVAL={interval}"),
                Box::new(move |d: Date| {
                    start.date().until(d).unwrap().get_days() as i64 % interval == 0
                }),
            ),
            1 => {
                let weekday = start.weekday();
                (
                    format!("FREQ=WEEKLY;INTERVAL={interval}"),
                    Box::new(move |d: Date| {
                        d.weekday() == weekday
                            && (start.date().until(d).unwrap().get_days() as i64 / 7) % interval
                                == 0
                    }),
                )
            }
            _ => {
                let day = start.day();
                (
                    "FREQ=MONTHLY".to_owned(),
                    Box::new(move |d: Date| d.day() == day),
                )
            }
        };
        let text = format!(
            "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:x\nBEGIN:VEVENT\nUID:p\nDTSTAMP:20250101T000000Z\n\
             DTSTART;TZID=Europe/Madrid:{}\nDURATION:PT30M\nRRULE:{rule}\nEND:VEVENT\nEND:VCALENDAR\n",
            value::format_date_time(start)
        );
        let object = obj(&text);
        let (from, to) = (utc("2026-01-01T00:00:00Z"), utc("2026-07-01T00:00:00Z"));
        let got: Vec<i64> = expand(&object, from, to, &TimeZone::UTC, 1000)
            .instances
            .iter()
            .map(|i| i.start)
            .collect();
        let mut want = Vec::new();
        let mut day = start.date();
        while day < date(2026, 8, 1) {
            let instant = tz::to_instant(day.at(start.hour(), start.minute(), 0, 0), &madrid);
            if matches(day) && instant + 1800 > from && instant < to {
                want.push(instant);
            }
            day = day.tomorrow().unwrap();
        }
        assert_eq!(got, want, "{rule} from {start}");
    }
}

#[test]
fn tzid_resolution_rules() {
    let empty = IcalObject::new();
    let iana = |tzid: &str| tz::resolve(tzid, &empty).iana;
    assert_eq!(iana("europe/berlin").as_deref(), Some("Europe/Berlin"));
    assert!(iana("US/Eastern").is_some(), "links resolve");
    assert_eq!(
        iana("/mozilla.org/20070129_1/Europe/Berlin").as_deref(),
        Some("Europe/Berlin")
    );
    assert_eq!(
        iana("/freeassociation.sourceforge.net/Europe/Madrid").as_deref(),
        Some("Europe/Madrid")
    );
    assert_eq!(
        iana("W. Europe Standard Time").as_deref(),
        Some("Europe/Berlin")
    );
    assert_eq!(
        iana("Eastern Standard Time").as_deref(),
        Some("America/New_York")
    );
    assert_eq!(
        iana("(UTC+01:00) Amsterdam, Berlin, Bern, Rome, Stockholm, Vienna").as_deref(),
        Some("Europe/Berlin")
    );
    let display = tz::resolve("(UTC+05:45) Somewhere new", &empty);
    assert_eq!(display.iana, None);
    assert_eq!(
        display
            .zone
            .to_offset(jiff::Timestamp::UNIX_EPOCH)
            .seconds(),
        5 * 3600 + 45 * 60
    );

    let with = obj(&format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:x\nBEGIN:VTIMEZONE\nTZID:Custom Berlin\n\
         X-LIC-LOCATION:Europe/Berlin\nEND:VTIMEZONE\nBEGIN:VTIMEZONE\nTZID:Mystery\n\
         BEGIN:DAYLIGHT\nTZOFFSETFROM:+0300\nTZOFFSETTO:+0400\nDTSTART:19700301T020000\nEND:DAYLIGHT\n\
         BEGIN:STANDARD\nTZOFFSETFROM:+0400\nTZOFFSETTO:+0300\nDTSTART:19701001T030000\nEND:STANDARD\n\
         END:VTIMEZONE\n{EVENT}END:VCALENDAR\n"
    ));
    assert_eq!(
        tz::resolve("Custom Berlin", &with).iana.as_deref(),
        Some("Europe/Berlin")
    );
    let mystery = tz::resolve("Mystery", &with);
    assert_eq!(mystery.iana, None);
    assert_eq!(
        mystery
            .zone
            .to_offset(jiff::Timestamp::UNIX_EPOCH)
            .seconds(),
        3 * 3600
    );
    let nothing = tz::resolve("Unheard of", &with);
    assert_eq!(
        nothing
            .zone
            .to_offset(jiff::Timestamp::UNIX_EPOCH)
            .seconds(),
        0
    );

    // An Outlook event lands at the right instant through the Windows name.
    let outlook = parse(CORPUS[3].1, &Limits::STORED).unwrap();
    let all = expand(
        &outlook,
        utc("2026-12-01T00:00:00Z"),
        utc("2026-12-31T00:00:00Z"),
        &TimeZone::UTC,
        10,
    );
    assert_eq!(all.instances[0].start, utc("2026-12-03T13:30:00Z"));
}

#[test]
fn vtimezone_for_zones_with_and_without_dst() {
    let madrid = tz::vtimezone("Europe/Madrid", 2026).unwrap();
    let text = madrid.to_text();
    assert!(text.contains("TZID:Europe/Madrid\r\n"), "{text}");
    assert!(text.contains("BEGIN:DAYLIGHT\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\nTZNAME:CEST\r\nDTSTART:20260329T020000\r\nRRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\n"), "{text}");
    assert!(text.contains("BEGIN:STANDARD\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\nTZNAME:CET\r\nDTSTART:20261025T030000\r\nRRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\n"), "{text}");
    let new_york = tz::vtimezone("America/New_York", 2026).unwrap().to_text();
    assert!(new_york.contains("BYMONTH=3;BYDAY=2SU"), "{new_york}");
    assert!(new_york.contains("BYMONTH=11;BYDAY=1SU"), "{new_york}");
    let tokyo = tz::vtimezone("Asia/Tokyo", 2026).unwrap();
    assert_eq!(tokyo.children.len(), 1);
    assert!(tokyo.to_text().contains("TZOFFSETTO:+0900"));
    assert!(tz::vtimezone("Not/AZone", 2026).is_none());
    // What we write, we read back to the same zone.
    let mut object = IcalObject::new();
    object.root.children.push(madrid);
    assert_eq!(
        tz::resolve("Europe/Madrid", &object).iana.as_deref(),
        Some("Europe/Madrid")
    );
    assert!(!tz::tzdb_version().is_empty());
}

#[test]
fn free_busy_merge() {
    let p = |start, end, busy| Period { start, end, busy };
    let merged = freebusy::merge(vec![
        p(10, 20, Busy::Tentative),
        p(15, 30, Busy::Confirmed),
        p(25, 40, Busy::Unavailable),
        p(40, 50, Busy::Unavailable),
        p(60, 70, Busy::Tentative),
        p(65, 66, Busy::Tentative),
        p(80, 80, Busy::Confirmed),
    ]);
    assert_eq!(
        merged,
        [
            p(10, 15, Busy::Tentative),
            p(15, 30, Busy::Confirmed),
            p(30, 50, Busy::Unavailable),
            p(60, 70, Busy::Tentative),
        ]
    );
    assert_eq!(
        freebusy::clip(merged, 12, 65).first(),
        Some(&p(12, 15, Busy::Tentative))
    );
}

#[test]
fn values() {
    assert_eq!(value::escape("a,b;c\\d\ne"), "a\\,b\\;c\\\\d\\ne");
    assert_eq!(value::text("a\\,b\\;c\\\\d\\ne\\N"), "a,b;c\\d\ne\n");
    let d = Duration::parse("-PT15M").unwrap();
    assert_eq!((d.negative, d.days, d.seconds), (true, 0, 900));
    assert_eq!(Duration::parse("P1W").unwrap().days, 7);
    assert_eq!(Duration::parse("P1DT2H3M4S").unwrap().seconds, 7384);
    assert!(Duration::parse("P").is_none() && Duration::parse("PT1").is_none());
    assert_eq!(Duration::parse("P2W").unwrap().to_value(), "P2W");
    assert_eq!(Duration::parse("PT1H30M").unwrap().to_value(), "PT1H30M");
    assert_eq!(Duration::parse("PT0S").unwrap().to_value(), "PT0S");
    assert_eq!(Duration::parse("-P1DT1S").unwrap().to_value(), "-P1DT1S");
    assert_eq!(value::utc_offset("-0530"), Some(-19800));
    assert_eq!(value::format_utc_offset(-19800), "-0530");
    assert_eq!(value::utc_offset("+05"), None);
    assert_eq!(
        value::cal_address("MAILTO:Bo@Example.NET").as_deref(),
        Some("bo@example.net")
    );
    assert_eq!(value::cal_address("urn:uuid:123"), None);
    let line = Line::new("DTSTART", "20261201T100000").with_param("TZID", "Europe/Madrid");
    let when = DateOrDateTime::from_line(&line).unwrap();
    assert_eq!(when.tzid(), Some("Europe/Madrid"));
    assert_eq!(when.to_line("DTSTART"), line);
    assert!(DateOrDateTime::parse("20261301", false, None).is_none());
    assert!(DateOrDateTime::parse("20261201T250000", false, None).is_none());
    assert_eq!(
        DateOrDateTime::parse("20261231T235960Z", false, None)
            .unwrap()
            .local(),
        date(2026, 12, 31).at(23, 59, 59, 0)
    );
    let _: Local = date(2026, 1, 1).at(0, 0, 0, 0);
}

#[test]
fn scheduling_objects() {
    let tb = parse(CORPUS[1].1, &Limits::STORED).unwrap();
    assert!(tb.is_scheduling());
    // Outlook writes ORGANIZER without attendees: not a scheduling object.
    let outlook = parse(CORPUS[3].1, &Limits::STORED).unwrap();
    assert!(!outlook.is_scheduling());
}

/// Mutated corpus text never panics and parses in bounded time.
#[test]
fn parse_survives_mutations() {
    let started = std::time::Instant::now();
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let junk = [
        ";",
        ":",
        "\"",
        "\r\n",
        "\r\n ",
        "BEGIN:VEVENT\r\n",
        "END:VEVENT\r\n",
        "RRULE:FREQ=SECONDLY\r\n",
        "=",
        ",",
        "^",
        "\\",
        "Z",
        "T",
        "99",
        "ñ",
    ];
    for round in 0..3000 {
        let (_, text) = CORPUS[round % CORPUS.len()];
        let mut text = text.to_owned();
        for _ in 0..1 + next(6) {
            let mut at = next(text.len() + 1);
            while !text.is_char_boundary(at) {
                at -= 1;
            }
            match next(3) {
                0 => text.insert_str(at, junk[next(junk.len())]),
                1 => {
                    let mut end = (at + next(20)).min(text.len());
                    while !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    text.replace_range(at..end, "");
                }
                _ => text.truncate(at),
            }
        }
        if let Ok(object) = parse(&text, &Limits::STORED) {
            let _ = object.validate_stored();
            let _ = object.index(&TimeZone::UTC);
            let _ = expand(
                &object,
                utc("2026-01-01T00:00:00Z"),
                utc("2027-01-01T00:00:00Z"),
                &TimeZone::UTC,
                1000,
            );
            assert_eq!(
                parse(&object.to_text(), &Limits::STORED).map(|o| o.to_text()),
                Ok(object.to_text())
            );
        }
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(60));
}
