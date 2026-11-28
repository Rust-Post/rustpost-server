use super::*;
use rp_blob::FsBlobStore;
use rp_ical::Limits;
use rp_store::Store;

struct Env {
    _dir: tempfile::TempDir,
    calendars: Calendars,
    ana: Account,
    bo: Account,
    cy: Account,
    dee: Account,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let mail = Mail::new(
        store.clone() as Arc<dyn Store>,
        Arc::new(FsBlobStore::new(dir.path().join("blobs"))),
    );
    let org = store.create_org("o").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let mut accounts = Vec::new();
    for (login, name) in [("ana", "Ana"), ("bo", "Bo"), ("cy", "Cy"), ("dee", "Dee")] {
        let address = format!("{login}@example.org");
        accounts.push(store.create_account(org, &address, name).await.unwrap());
    }
    let calendars = Calendars::new(
        store as Arc<dyn rp_store::CalendarStore>,
        mail,
        Config {
            default_time_zone: "Europe/Madrid".into(),
        },
    )
    .unwrap();
    let dee = accounts.pop().unwrap();
    let cy = accounts.pop().unwrap();
    let bo = accounts.pop().unwrap();
    let ana = accounts.pop().unwrap();
    Env {
        _dir: dir,
        calendars,
        ana,
        bo,
        cy,
        dee,
    }
}

fn ical(text: &str) -> IcalObject {
    rp_ical::parse(&text.replace('\n', "\r\n"), &Limits::STORED).unwrap()
}

fn event(uid: &str, extra: &str) -> IcalObject {
    ical(&format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:test\nBEGIN:VEVENT\nUID:{uid}\nDTSTAMP:20261101T000000Z\n\
         DTSTART:20261201T100000Z\nDTEND:20261201T110000Z\nSUMMARY:Secret plans\n\
         DESCRIPTION:Details\nLOCATION:Room 1\n{extra}BEGIN:VALARM\nACTION:DISPLAY\nTRIGGER:-PT15M\n\
         DESCRIPTION:Alarm\nEND:VALARM\nEND:VEVENT\nEND:VCALENDAR\n"
    ))
}

const ATTENDEES: &str =
    "ORGANIZER:mailto:ana@example.org\nATTENDEE;PARTSTAT=NEEDS-ACTION:mailto:x@else.net\n";

fn utc(text: &str) -> i64 {
    text.parse::<rp_ical::jiff::Timestamp>()
        .unwrap()
        .as_second()
}

impl Env {
    fn actor<'a>(&self, account: &'a Account) -> Actor<'a> {
        Actor::new(account)
    }

    async fn default_calendar(&self, account: &Account) -> CalendarView {
        let actor = Actor::new(account);
        let all = self
            .calendars
            .calendars_of(&actor, account.id)
            .await
            .unwrap();
        all.into_iter().find(|c| c.is_default).unwrap()
    }

    /// Ana's default calendar shared with Bo (write) and Cy (read).
    async fn shared(&self) -> CalendarView {
        let home = self.default_calendar(&self.ana).await;
        let ana = self.actor(&self.ana);
        self.calendars
            .share(&ana, home.id, self.bo.id, ShareAccess::Write)
            .await
            .unwrap();
        self.calendars
            .share(&ana, home.id, self.cy.id, ShareAccess::Read)
            .await
            .unwrap();
        home
    }

    async fn put(
        &self,
        who: &Account,
        calendar: CalendarId,
        name: &str,
        object: IcalObject,
    ) -> Result<PutResult> {
        self.calendars
            .put(
                &self.actor(who),
                self.ana.id,
                calendar,
                name,
                object,
                PutOptions::default(),
            )
            .await
    }
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Ok,
    NotFound,
    Forbidden,
    Refused(Refusal),
}

fn outcome<T>(result: Result<T>) -> Outcome {
    match result {
        Ok(_) => Outcome::Ok,
        Err(CalendarError::NotFound) => Outcome::NotFound,
        Err(CalendarError::Forbidden) => Outcome::Forbidden,
        Err(CalendarError::Refused(why)) => Outcome::Refused(why),
        Err(other) => panic!("unexpected {other:?}"),
    }
}

/// docs/calendar.md 3.3, row by row, for the owner, a `write` sharee, a
/// `read` sharee and a stranger.
#[tokio::test(flavor = "multi_thread")]
async fn permission_table() {
    let env = env().await;
    let home = env.shared().await;
    let ana = env.actor(&env.ana);
    env.put(&env.ana, home.id, "plain.ics", event("plain", ""))
        .await
        .unwrap();
    env.put(
        &env.ana,
        home.id,
        "private.ics",
        event("private", "CLASS:PRIVATE\n"),
    )
    .await
    .unwrap();
    env.put(
        &env.ana,
        home.id,
        "meeting.ics",
        event("meeting", ATTENDEES),
    )
    .await
    .unwrap();
    use Outcome::*;
    let who = [&env.ana, &env.bo, &env.cy, &env.dee];
    let names = ["owner", "write", "read", "stranger"];

    let mut rows: Vec<(&str, [Outcome; 4])> = Vec::new();
    let mut row = |name: &'static str, results: Vec<Outcome>| {
        rows.push((name, results.try_into().unwrap()));
    };

    let mut see = Vec::new();
    let mut read = Vec::new();
    for account in who {
        let actor = env.actor(account);
        see.push(outcome(
            env.calendars.calendar(&actor, env.ana.id, home.id).await,
        ));
        read.push(outcome(
            env.calendars
                .object_by_name(&actor, env.ana.id, home.id, "plain.ics")
                .await,
        ));
    }
    row("see the calendar", see);
    row("read objects", read);

    let mut plain = Vec::new();
    let mut scheduled = Vec::new();
    let mut private = Vec::new();
    let mut delete_private = Vec::new();
    for (i, account) in who.iter().enumerate() {
        plain.push(outcome(
            env.put(
                account,
                home.id,
                &format!("new{i}.ics"),
                event(&format!("new{i}"), ""),
            )
            .await,
        ));
        scheduled.push(outcome(
            env.put(account, home.id, "meeting.ics", event("meeting", ATTENDEES))
                .await,
        ));
        private.push(outcome(
            env.put(
                account,
                home.id,
                "private.ics",
                event("private", "CLASS:PRIVATE\n"),
            )
            .await,
        ));
        delete_private.push(outcome(
            env.calendars
                .delete(
                    &env.actor(account),
                    env.ana.id,
                    home.id,
                    "private.ics",
                    PutOptions::default(),
                )
                .await,
        ));
        // The owner deleted it: put it back for the others.
        if i == 0 {
            env.put(
                &env.ana,
                home.id,
                "private.ics",
                event("private", "CLASS:PRIVATE\n"),
            )
            .await
            .unwrap();
        }
    }
    row("write without attendees", plain);
    row("write with attendees", scheduled);
    row("change a private event", private);
    row("delete a private event", delete_private);

    let mut own_view = Vec::new();
    let mut manage = Vec::new();
    let mut share = Vec::new();
    let mut destroy = Vec::new();
    let other = env
        .calendars
        .create_calendar(&ana, NewCalendar::named("Other"))
        .await
        .unwrap();
    env.calendars
        .share(&ana, other.id, env.bo.id, ShareAccess::Write)
        .await
        .unwrap();
    env.calendars
        .share(&ana, other.id, env.cy.id, ShareAccess::Read)
        .await
        .unwrap();
    for account in who {
        let actor = env.actor(account);
        let rename = CalendarChange {
            name: Some(Some(format!("{}'s name", account.display_name))),
            color: Some(Some("#00aa00".into())),
            ..Default::default()
        };
        own_view.push(outcome(
            env.calendars
                .update_calendar(&actor, env.ana.id, home.id, rename)
                .await,
        ));
        let describe = CalendarChange {
            description: Some(Some("x".into())),
            ..Default::default()
        };
        manage.push(outcome(
            env.calendars
                .update_calendar(&actor, env.ana.id, home.id, describe)
                .await,
        ));
        share.push(outcome(
            env.calendars
                .share(&actor, other.id, env.dee.id, ShareAccess::Read)
                .await,
        ));
        destroy.push(outcome(
            env.calendars.destroy_calendar(&actor, other.id, true).await,
        ));
    }
    row("change name and colour", own_view);
    row("change the description", manage);
    row("share", share);
    row("delete the calendar", destroy);

    let mut free_busy = Vec::new();
    for account in who {
        let actor = env.actor(account);
        free_busy.push(
            match env
                .calendars
                .free_busy(
                    &actor,
                    "ana@example.org",
                    utc("2026-12-01T00:00:00Z"),
                    utc("2026-12-02T00:00:00Z"),
                    None,
                )
                .await
            {
                std::result::Result::Ok(Some(periods)) if !periods.is_empty() => Ok,
                other => panic!("{other:?}"),
            },
        );
    }
    row("free/busy of the owner", free_busy);

    let expected: Vec<(&str, [Outcome; 4])> = vec![
        ("see the calendar", [Ok, Ok, Ok, NotFound]),
        ("read objects", [Ok, Ok, Ok, NotFound]),
        ("write without attendees", [Ok, Ok, Forbidden, NotFound]),
        (
            "write with attendees",
            [
                Ok,
                Refused(Refusal::ScheduledEventInSharedCalendar),
                Forbidden,
                NotFound,
            ],
        ),
        (
            "change a private event",
            [Ok, Refused(Refusal::PrivateEvent), Forbidden, NotFound],
        ),
        (
            "delete a private event",
            [Ok, Refused(Refusal::PrivateEvent), Forbidden, NotFound],
        ),
        ("change name and colour", [Ok, Ok, Ok, NotFound]),
        (
            "change the description",
            [Ok, Forbidden, Forbidden, NotFound],
        ),
        ("share", [Ok, NotFound, NotFound, NotFound]),
        ("delete the calendar", [Ok, NotFound, NotFound, NotFound]),
        ("free/busy of the owner", [Ok, Ok, Ok, Ok]),
    ];
    for ((name, got), (want_name, want)) in rows.iter().zip(&expected) {
        assert_eq!(name, want_name);
        for i in 0..4 {
            assert_eq!(got[i], want[i], "{name}: {}", names[i]);
        }
    }
    assert_eq!(rows.len(), expected.len());

    // Each sharee's rename landed on their own copy only.
    let as_bo = env
        .calendars
        .calendar(&env.actor(&env.bo), env.ana.id, home.id)
        .await
        .unwrap();
    let as_cy = env
        .calendars
        .calendar(&env.actor(&env.cy), env.ana.id, home.id)
        .await
        .unwrap();
    let as_ana = env
        .calendars
        .calendar(&ana, env.ana.id, home.id)
        .await
        .unwrap();
    assert_eq!(as_bo.name, "Bo's name");
    assert_eq!(as_cy.name, "Cy's name");
    assert_eq!(as_ana.name, "Ana's name");
    assert_eq!(as_bo.color.as_deref(), Some("#00AA00"));
    assert_eq!(
        (as_bo.access, as_cy.access, as_ana.access),
        (Access::Write, Access::Read, Access::Owner)
    );
    assert_eq!(as_bo.availability, Availability::None);
    assert!(as_bo.shares.is_empty());
    assert_eq!(as_ana.shares.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn sharees_see_private_events_redacted_and_no_alarms() {
    let env = env().await;
    let home = env.shared().await;
    let private = env
        .put(
            &env.ana,
            home.id,
            "p.ics",
            event("p", "CLASS:CONFIDENTIAL\nX-SECRET:1\n"),
        )
        .await
        .unwrap();
    env.put(&env.ana, home.id, "q.ics", event("q", ""))
        .await
        .unwrap();

    let as_owner = env
        .calendars
        .object_by_name(&env.actor(&env.ana), env.ana.id, home.id, "p.ics")
        .await
        .unwrap();
    assert!(as_owner.ical.to_text().contains("SUMMARY:Secret plans"));
    for sharee in [&env.bo, &env.cy] {
        let seen = env
            .calendars
            .object_by_name(&env.actor(sharee), env.ana.id, home.id, "p.ics")
            .await
            .unwrap();
        assert_eq!(
            seen.meta.etag(),
            private.meta.etag(),
            "the ETag is unchanged"
        );
        let event = seen.ical.master().unwrap();
        let names: Vec<&str> = event.lines.iter().map(|l| l.name.as_str()).collect();
        assert_eq!(names, ["UID", "DTSTAMP", "DTSTART", "DTEND", "CLASS"]);
        assert!(event.children.is_empty());

        let plain = env
            .calendars
            .object_by_name(&env.actor(sharee), env.ana.id, home.id, "q.ics")
            .await
            .unwrap();
        let text = plain.ical.to_text();
        assert!(text.contains("SUMMARY:Secret plans"));
        assert!(!text.contains("VALARM"), "{text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sharees_write_keeps_the_owners_alarms() {
    let env = env().await;
    let home = env.shared().await;
    env.put(&env.ana, home.id, "e.ics", event("e", ""))
        .await
        .unwrap();
    let mut edited = event("e", "");
    edited
        .master_mut()
        .unwrap()
        .set(rp_ical::Line::text_value("SUMMARY", "Edited by Bo"));
    // Bo's client added an alarm of its own; it is dropped.
    edited.master_mut().unwrap().children[0].set(rp_ical::Line::new("TRIGGER", "-PT1H"));
    let result = env.put(&env.bo, home.id, "e.ics", edited).await.unwrap();
    assert!(result.rewritten);
    let stored = env
        .calendars
        .object_by_name(&env.actor(&env.ana), env.ana.id, home.id, "e.ics")
        .await
        .unwrap();
    let text = stored.ical.to_text();
    assert!(text.contains("SUMMARY:Edited by Bo"));
    assert!(text.contains("TRIGGER:-PT15M"), "{text}");
    assert!(!text.contains("TRIGGER:-PT1H"));
    assert_eq!(text.matches("BEGIN:VALARM").count(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn preconditions_etags_and_schedule_tags() {
    let env = env().await;
    let home = env.default_calendar(&env.ana).await;
    let ana = env.actor(&env.ana);
    let put = |object: IcalObject, precondition: Precondition| {
        env.calendars.put(
            &ana,
            env.ana.id,
            home.id,
            "a.ics",
            object,
            PutOptions::with(precondition),
        )
    };
    let first = put(event("a", ""), Precondition::IfNoneMatch)
        .await
        .unwrap();
    assert!(first.created && !first.rewritten);
    assert_eq!(
        first.meta.etag(),
        format!("\"{}-{}\"", first.meta.id, first.meta.modseq)
    );
    assert!(matches!(
        put(event("a", ""), Precondition::IfNoneMatch).await,
        Err(CalendarError::PreconditionFailed)
    ));
    assert!(matches!(
        put(event("a", ""), Precondition::IfMatch("\"1-1\"".into())).await,
        Err(CalendarError::PreconditionFailed)
    ));
    assert!(matches!(
        put(
            event("a", ""),
            Precondition::IfMatch(format!("W/{}", first.meta.etag()))
        )
        .await,
        Err(CalendarError::PreconditionFailed)
    ));
    let second = put(
        event("a", "SEQUENCE:1\n"),
        Precondition::IfMatch(first.meta.etag()),
    )
    .await
    .unwrap();
    assert!(!second.created);
    assert_ne!(second.meta.etag(), first.meta.etag());
    assert!(
        put(event("a", ""), Precondition::IfMatch("*".into()))
            .await
            .is_ok()
    );
    let current = env
        .calendars
        .object_by_name(&ana, env.ana.id, home.id, "a.ics")
        .await
        .unwrap();
    assert!(matches!(
        put(
            event("a", ""),
            Precondition::IfScheduleTagMatch(first.meta.schedule_tag())
        )
        .await,
        Err(CalendarError::PreconditionFailed)
    ));
    assert!(
        put(
            event("a", ""),
            Precondition::IfScheduleTagMatch(current.meta.schedule_tag())
        )
        .await
        .is_ok()
    );

    // Two writers with the same If-Match: exactly one wins.
    let current = env
        .calendars
        .object_by_name(&ana, env.ana.id, home.id, "a.ics")
        .await
        .unwrap();
    let tag = current.meta.etag();
    let (one, two) = tokio::join!(
        env.calendars.put(
            &ana,
            env.ana.id,
            home.id,
            "a.ics",
            event("a", "X-ONE:1\n"),
            PutOptions::with(Precondition::IfMatch(tag.clone()))
        ),
        env.calendars.put(
            &ana,
            env.ana.id,
            home.id,
            "a.ics",
            event("a", "X-TWO:1\n"),
            PutOptions::with(Precondition::IfMatch(tag))
        ),
    );
    assert_eq!(
        usize::from(one.is_ok()) + usize::from(two.is_ok()),
        1,
        "{one:?} {two:?}"
    );

    // UID rules surface as refusals naming the existing object.
    let other = env
        .calendars
        .create_calendar(&ana, NewCalendar::named("Other"))
        .await
        .unwrap();
    let conflict = env
        .calendars
        .put(
            &ana,
            env.ana.id,
            home.id,
            "b.ics",
            event("a", ""),
            PutOptions::default(),
        )
        .await;
    assert!(matches!(
        conflict,
        Err(CalendarError::Refused(Refusal::UidConflict { ref existing })) if *existing == first.meta.id.to_string()
    ));
    let elsewhere = env
        .calendars
        .put(
            &ana,
            env.ana.id,
            other.id,
            "b.ics",
            event("a", ""),
            PutOptions::default(),
        )
        .await;
    assert!(matches!(
        elsewhere,
        Err(CalendarError::Refused(Refusal::UidInOtherCalendar { .. }))
    ));
    let changed = env
        .calendars
        .put(
            &ana,
            env.ana.id,
            home.id,
            "a.ics",
            event("z", ""),
            PutOptions::default(),
        )
        .await;
    assert!(matches!(
        changed,
        Err(CalendarError::Refused(Refusal::UidChanged))
    ));
    let bad_name = env
        .calendars
        .put(
            &ana,
            env.ana.id,
            home.id,
            "a/b.ics",
            event("y", ""),
            PutOptions::default(),
        )
        .await;
    assert!(matches!(
        bad_name,
        Err(CalendarError::Refused(Refusal::InvalidName))
    ));
    let todo = ical(
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:x\nBEGIN:VTODO\nUID:t\nEND:VTODO\nEND:VCALENDAR\n",
    );
    let invalid = env
        .calendars
        .put(
            &ana,
            env.ana.id,
            home.id,
            "t.ics",
            todo,
            PutOptions::default(),
        )
        .await;
    assert!(matches!(
        invalid,
        Err(CalendarError::Invalid(
            rp_ical::IcalError::UnsupportedComponent(_)
        ))
    ));

    // Delete, then sync shows the removal.
    let before = env
        .calendars
        .changes(&ana, env.ana.id, home.id, None, 100)
        .await
        .unwrap();
    assert_eq!(before.changed.len(), 1);
    assert!(before.removed.is_empty());
    assert!(matches!(
        env.calendars
            .delete(
                &ana,
                env.ana.id,
                home.id,
                "a.ics",
                PutOptions::with(Precondition::IfMatch("\"1-1\"".into()))
            )
            .await,
        Err(CalendarError::PreconditionFailed)
    ));
    env.calendars
        .delete(&ana, env.ana.id, home.id, "a.ics", PutOptions::default())
        .await
        .unwrap();
    let after = env
        .calendars
        .changes(&ana, env.ana.id, home.id, Some(before.token), 100)
        .await
        .unwrap();
    assert_eq!(after.removed, ["a.ics"]);
    assert!(matches!(
        env.calendars
            .changes(&ana, env.ana.id, home.id, Some(after.token + 1000), 100)
            .await,
        Err(CalendarError::PreconditionFailed)
    ));
    assert!(matches!(
        env.calendars
            .delete(&ana, env.ana.id, home.id, "a.ics", PutOptions::default())
            .await,
        Err(CalendarError::NotFound)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn moves_need_write_on_both_calendars() {
    let env = env().await;
    let home = env.shared().await;
    let ana = env.actor(&env.ana);
    let other = env
        .calendars
        .create_calendar(&ana, NewCalendar::named("Other"))
        .await
        .unwrap();
    env.calendars
        .share(&ana, other.id, env.bo.id, ShareAccess::Read)
        .await
        .unwrap();
    env.put(&env.ana, home.id, "m.ics", event("m", ""))
        .await
        .unwrap();
    let bo = env.actor(&env.bo);
    let refused = env
        .calendars
        .move_object(
            &bo,
            env.ana.id,
            home.id,
            "m.ics",
            other.id,
            "m.ics",
            Precondition::None,
        )
        .await;
    assert!(matches!(refused, Err(CalendarError::Forbidden)));
    let moved = env
        .calendars
        .move_object(
            &ana,
            env.ana.id,
            home.id,
            "m.ics",
            other.id,
            "moved.ics",
            Precondition::None,
        )
        .await
        .unwrap();
    assert_eq!(moved.meta.calendar, other.id);
    assert_eq!(moved.meta.resource_name, "moved.ics");
    env.put(&env.ana, home.id, "n.ics", event("n", ""))
        .await
        .unwrap();
    let taken = env
        .calendars
        .move_object(
            &ana,
            env.ana.id,
            home.id,
            "n.ics",
            other.id,
            "moved.ics",
            Precondition::None,
        )
        .await;
    assert!(matches!(taken, Err(CalendarError::PreconditionFailed)));
}

fn recurring(uid: &str, start: &str, zone: &str, rule: &str, extra: &str) -> IcalObject {
    ical(&format!(
        "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:test\nBEGIN:VEVENT\nUID:{uid}\nDTSTAMP:20260101T000000Z\n\
         DTSTART{zone}:{start}\nDURATION:PT1H\nRRULE:{rule}\n{extra}END:VEVENT\nEND:VCALENDAR\n"
    ))
}

/// Range queries and instance lists against expanding every object over
/// all time and filtering.
#[tokio::test(flavor = "multi_thread")]
async fn ranges_match_a_naive_expansion() {
    let env = env().await;
    let home = env.default_calendar(&env.ana).await;
    let ana = env.actor(&env.ana);
    let objects = [
        recurring(
            "daily",
            "20260301T090000",
            ";TZID=Europe/Madrid",
            "FREQ=DAILY;COUNT=40",
            "",
        ),
        recurring(
            "weekly",
            "20250106T180000",
            ";TZID=America/New_York",
            "FREQ=WEEKLY;BYDAY=MO,TH",
            "",
        ),
        recurring(
            "monthly",
            "20260115T120000Z",
            "",
            "FREQ=MONTHLY;UNTIL=20261231T000000Z",
            "EXDATE:20260615T120000Z\n",
        ),
        recurring(
            "floating",
            "20260320T230000",
            "",
            "FREQ=WEEKLY;INTERVAL=2",
            "",
        ),
        recurring("yearly", "19990329", ";VALUE=DATE", "FREQ=YEARLY", ""),
        event("single", ""),
    ];
    for (i, object) in objects.iter().enumerate() {
        env.put(&env.ana, home.id, &format!("{i}.ics"), object.clone())
            .await
            .unwrap();
    }
    let zone = env.calendars.floating_zone(&home);
    assert_eq!(zone.iana_name(), Some("Europe/Madrid"));
    let windows = [
        ("2026-03-28T00:00:00Z", "2026-04-02T00:00:00Z"),
        ("2026-06-14T00:00:00Z", "2026-06-16T00:00:00Z"),
        ("2026-12-01T10:30:00Z", "2026-12-01T10:31:00Z"),
        ("2027-03-28T22:00:00Z", "2027-03-29T23:00:00Z"),
        ("2025-01-01T00:00:00Z", "2025-01-10T00:00:00Z"),
    ];
    for (from, to) in windows {
        let (from, to) = (utc(from), utc(to));
        let mut want_objects: Vec<String> = Vec::new();
        let mut want_instances: Vec<(String, i64)> = Vec::new();
        for object in &objects {
            let all = rp_ical::recur::expand(
                object,
                rp_ical::MIN_DATE,
                rp_ical::MAX_DATE,
                &zone,
                100_000,
            );
            let inside: Vec<i64> = all
                .instances
                .iter()
                .filter(|i| i.start < to && i.end > from)
                .map(|i| i.start)
                .collect();
            if !inside.is_empty() {
                want_objects.push(object.uid().unwrap().to_owned());
            }
            for start in inside {
                want_instances.push((object.uid().unwrap().to_owned(), start));
            }
        }
        let mut got: Vec<String> = env
            .calendars
            .in_range(&ana, env.ana.id, home.id, from, to)
            .await
            .unwrap()
            .into_iter()
            .map(|o| o.meta.uid)
            .collect();
        got.sort();
        want_objects.sort();
        assert_eq!(got, want_objects, "{from}..{to}");
        let mut instances: Vec<(String, i64)> = env
            .calendars
            .instances(&ana, env.ana.id, &[home.id], from, to, &zone)
            .await
            .unwrap()
            .into_iter()
            .map(|(meta, i)| (meta.uid, i.start))
            .collect();
        instances.sort();
        want_instances.sort();
        assert_eq!(instances, want_instances, "{from}..{to}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn free_busy_counts_what_6_7_says() {
    let env = env().await;
    let home = env.default_calendar(&env.ana).await;
    let ana = env.actor(&env.ana);
    let at = |uid: &str, hour: u32, extra: &str| {
        ical(&format!(
            "BEGIN:VCALENDAR\nVERSION:2.0\nPRODID:t\nBEGIN:VEVENT\nUID:{uid}\nDTSTAMP:20260101T000000Z\n\
             DTSTART:20261201T{hour:02}0000Z\nDURATION:PT1H\n{extra}END:VEVENT\nEND:VCALENDAR\n"
        ))
    };
    let invited = |partstat: &str| {
        format!(
            "ORGANIZER:mailto:x@else.net\nATTENDEE;PARTSTAT={partstat}:mailto:ana@example.org\n"
        )
    };
    let objects = [
        at("busy", 8, ""),
        at("free", 9, "TRANSP:TRANSPARENT\n"),
        at("cancelled", 10, "STATUS:CANCELLED\n"),
        at("tentative", 11, "STATUS:TENTATIVE\n"),
        at("declined", 12, &invited("DECLINED")),
        at("needs-action", 13, &invited("NEEDS-ACTION")),
        at("accepted", 14, &invited("ACCEPTED")),
        at("private", 15, "CLASS:PRIVATE\n"),
    ];
    for (i, object) in objects.into_iter().enumerate() {
        env.put(&env.ana, home.id, &format!("{i}.ics"), object)
            .await
            .unwrap();
    }
    let ignored = env
        .calendars
        .create_calendar(
            &ana,
            NewCalendar {
                availability: Availability::None,
                ..NewCalendar::named("Ignored")
            },
        )
        .await
        .unwrap();
    env.put(&env.ana, ignored.id, "x.ics", at("elsewhere", 17, ""))
        .await
        .unwrap();

    let (from, to) = (utc("2026-12-01T00:00:00Z"), utc("2026-12-02T00:00:00Z"));
    let periods = env
        .calendars
        .free_busy(&env.actor(&env.dee), "ANA@example.org", from, to, None)
        .await
        .unwrap()
        .unwrap();
    let hours = |p: &Period| ((p.start - from) / 3600, (p.end - from) / 3600, p.busy);
    let got: Vec<_> = periods.iter().map(hours).collect();
    assert_eq!(
        got,
        [
            (8, 9, Busy::Confirmed),
            (11, 12, Busy::Tentative),
            (13, 14, Busy::Tentative),
            (14, 16, Busy::Confirmed),
        ]
    );
    let without = env
        .calendars
        .free_busy(&ana, "ana@example.org", from, to, Some("busy"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(without.first().map(hours), Some((11, 12, Busy::Tentative)));
    assert_eq!(
        env.calendars
            .free_busy(&ana, "nobody@else.net", from, to, None)
            .await
            .unwrap(),
        None
    );
    assert!(matches!(
        env.calendars
            .free_busy(&ana, "ana@example.org", from, from + 63 * 86_400, None)
            .await,
        Err(CalendarError::Refused(Refusal::TooLarge))
    ));
    let one = env
        .calendars
        .calendar_free_busy(&ana, env.ana.id, ignored.id, from, to)
        .await
        .unwrap();
    assert_eq!(
        one.iter().map(hours).collect::<Vec<_>>(),
        [(17, 18, Busy::Confirmed)]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn calendar_validation_sharing_and_lists() {
    let env = env().await;
    let ana = env.actor(&env.ana);
    let refused = |result: Result<CalendarView>| match result {
        Err(CalendarError::Refused(why)) => why,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        refused(
            env.calendars
                .create_calendar(&ana, NewCalendar::named(""))
                .await
        ),
        Refusal::InvalidName
    );
    let bad_color = NewCalendar {
        color: Some("red".into()),
        ..NewCalendar::named("x")
    };
    assert_eq!(
        refused(env.calendars.create_calendar(&ana, bad_color).await),
        Refusal::InvalidColor
    );
    let bad_zone = NewCalendar {
        time_zone: Some("Mars/Olympus".into()),
        ..NewCalendar::named("x")
    };
    assert_eq!(
        refused(env.calendars.create_calendar(&ana, bad_zone).await),
        Refusal::InvalidTimeZone
    );
    let bad_slug = NewCalendar {
        slug: Some("inbox".into()),
        ..NewCalendar::named("x")
    };
    assert_eq!(
        refused(env.calendars.create_calendar(&ana, bad_slug).await),
        Refusal::InvalidName
    );

    let made = env
        .calendars
        .create_calendar(
            &ana,
            NewCalendar {
                slug: Some("work".into()),
                color: Some("#0b6e4f".into()),
                time_zone: Some("europe/madrid".into()),
                ..NewCalendar::named("Work")
            },
        )
        .await
        .unwrap();
    assert_eq!(made.color.as_deref(), Some("#0B6E4F"));
    assert_eq!(made.time_zone.as_deref(), Some("Europe/Madrid"));
    assert_eq!(
        env.calendars
            .calendar_by_slug(&ana, "work")
            .await
            .unwrap()
            .unwrap()
            .id,
        made.id
    );
    let uuid = env
        .calendars
        .create_calendar(&ana, NewCalendar::named("Auto"))
        .await
        .unwrap();
    assert_eq!(uuid.slug.len(), 36);

    let home = env.default_calendar(&env.ana).await;
    assert!(matches!(
        env.calendars.destroy_calendar(&ana, home.id, true).await,
        Err(CalendarError::Refused(Refusal::DefaultCalendar))
    ));
    assert!(matches!(
        env.calendars
            .share(&ana, made.id, env.ana.id, ShareAccess::Read)
            .await,
        Err(CalendarError::Refused(Refusal::ShareWithSelf))
    ));
    assert!(matches!(
        env.calendars
            .share(&ana, made.id, AccountId::generate(), ShareAccess::Read)
            .await,
        Err(CalendarError::Refused(Refusal::NotLocalUser))
    ));
    env.calendars
        .share(&ana, made.id, env.bo.id, ShareAccess::Read)
        .await
        .unwrap();
    let bo = env.actor(&env.bo);
    let sharers = env.calendars.sharers(&bo).await.unwrap();
    assert_eq!(sharers.len(), 1);
    assert_eq!(sharers[0].id, env.ana.id);
    let all = env.calendars.calendars(&bo).await.unwrap();
    assert_eq!(all.len(), 2, "Bo's own default and Ana's Work");
    assert_eq!(
        env.calendars
            .calendars_of(&bo, env.ana.id)
            .await
            .unwrap()
            .len(),
        1
    );
    let unsubscribe = CalendarChange {
        is_subscribed: Some(false),
        ..Default::default()
    };
    let view = env
        .calendars
        .update_calendar(&bo, env.ana.id, made.id, unsubscribe)
        .await
        .unwrap();
    assert!(!view.is_subscribed);
    env.calendars
        .unshare(&ana, made.id, env.bo.id)
        .await
        .unwrap();
    assert!(env.calendars.sharers(&bo).await.unwrap().is_empty());
    assert!(matches!(
        env.calendars.calendar(&bo, env.ana.id, made.id).await,
        Err(CalendarError::NotFound)
    ));

    env.calendars
        .set_default_calendar(&ana, made.id)
        .await
        .unwrap();
    assert_eq!(env.default_calendar(&env.ana).await.id, made.id);

    let found = env
        .calendars
        .search_principals(&ana, "example", 20)
        .await
        .unwrap();
    assert_eq!(found.len(), 4);
    assert!(
        env.calendars
            .search_principals(&ana, "e", 20)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        env.calendars.addresses(env.bo.id).await.unwrap(),
        ["bo@example.org"]
    );
    assert_eq!(env.calendars.purge(unix_now()).await.unwrap(), 0);
}
